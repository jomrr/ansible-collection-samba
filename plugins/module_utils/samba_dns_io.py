# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Samba DNS helpers: records for samba_dns_record, zone reads for the zone modules.

All ``samba`` imports (``samba.dcerpc.dnsp``, ``samba.ndr``) are lazy, via
importlib inside the functions - importing this module never requires the
bindings, so the static sanity phase stays green. The on-disk record structure
is ``dnsp.DnssrvRpcRecord`` (verified against samba 4.23.8), not the wire
``dnsserver.DNS_RPC_RECORD``.

These helpers translate between the plain "spec" dicts used by the samba-free
logic layer and the ``dnsp`` records stored in the directory. The zone reads
return a zone's aging properties from its ``dNSProperty`` attribute, decoded as
``dnsp.DnsProperty`` the way the DNS server itself reads them.
"""

from __future__ import annotations

import importlib
import time
from collections.abc import Iterable

from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_record_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_zone_logic as zone_logic
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ldb

#: Record types this module builds/extracts (the eight managed types).
_MANAGED_TYPES = ["A", "AAAA", "CNAME", "PTR", "NS", "MX", "SRV", "TXT"]
_NAME_DATA_TYPES = {"A", "AAAA", "CNAME", "PTR", "NS"}
#: TXT strings are joined with NUL for matching, so a multi-string record can
#: never accidentally compare equal to a single-string one.
_TXT_SEP = "\x00"
#: The node filter the DNS server itself uses (``dns_common_lookup``): when the
#: last record of a name is removed, samba keeps the dnsNode as a tombstone
#: (``dNSTombstoned=TRUE``) and never answers it, so every read here treats such
#: a node as absent.
LIVE_NODE_FILTER = "(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))"
#: Attempts for a compare-and-swap write (delete the exact old value and add
#: the new one in a single modify): when the old bytes are gone the DC answers
#: ERR_NO_SUCH_ATTRIBUTE, the writer re-reads and tries again.
CAS_RETRIES = 3
#: Seconds between the NT epoch (1601) and the Unix epoch (1970).
_NT_EPOCH_OFFSET = 11644473600


def load_dnsp():
    """Import and return ``samba.dcerpc.dnsp`` lazily."""
    return importlib.import_module("samba.dcerpc.dnsp")


def load_ndr():
    """Import and return ``samba.ndr`` lazily."""
    return importlib.import_module("samba.ndr")


def _type_const(dnsp, name):
    """Return the ``dnsp.DNS_TYPE_*`` constant for a type name."""
    return getattr(dnsp, "DNS_TYPE_" + name)


def _type_name(dnsp, wtype):
    """Return the managed type name for a wType, or ``None`` if unmanaged."""
    for name in _MANAGED_TYPES:
        if _type_const(dnsp, name) == wtype:
            return name
    return None


def build_record(spec, serial):
    """Build an on-disk ``dnsp.DnssrvRpcRecord`` from a record spec.

    ``serial`` is the zone serial the change belongs to (see
    :func:`bump_soa_serial`). Neither it nor the ttl affect identity (the
    matcher ignores both); the standard zone rank marks a static record.
    """
    dnsp = load_dnsp()
    rec = dnsp.DnssrvRpcRecord()
    rec.wType = _type_const(dnsp, spec["type"])
    rec.rank = dnsp.DNS_RANK_ZONE
    rec.dwSerial = serial
    rec.dwTtlSeconds = spec["ttl"]
    rtype = spec["type"]
    if rtype in _NAME_DATA_TYPES:
        rec.data = spec["value"]
    elif rtype == "MX":
        mx = dnsp.mx()
        mx.nameTarget = spec["value"]
        mx.wPriority = spec["preference"]
        rec.data = mx
    elif rtype == "SRV":
        srv = dnsp.srv()
        srv.nameTarget = spec["value"]
        srv.wPort = spec["port"]
        srv.wPriority = spec["priority"]
        srv.wWeight = spec["weight"]
        rec.data = srv
    elif rtype == "TXT":
        strings = dnsp.string_list()
        strings.count = 1
        strings.str = [spec["value"]]
        rec.data = strings
    return rec


def record_to_spec(rec):
    """Return the spec dict for a stored record, or ``None`` if it is unmanaged.

    Tombstone, SOA and any non-managed record types map to ``None`` so they are
    ignored by matching and preserved untouched by writes.
    """
    dnsp = load_dnsp()
    name = _type_name(dnsp, rec.wType)
    if name is None:
        return None
    spec = {"type": name, "ttl": rec.dwTtlSeconds}
    if name in _NAME_DATA_TYPES:
        spec["value"] = str(rec.data)
    elif name == "MX":
        spec["value"] = str(rec.data.nameTarget)
        spec["preference"] = rec.data.wPriority
    elif name == "SRV":
        spec["value"] = str(rec.data.nameTarget)
        spec["priority"] = rec.data.wPriority
        spec["weight"] = rec.data.wWeight
        spec["port"] = rec.data.wPort
    elif name == "TXT":
        spec["value"] = _TXT_SEP.join(str(s) for s in rec.data.str)
    return spec


def tombstone_record(serial):
    """Build the tombstone record samba leaves on a node whose last record went.

    ``EntombedTime`` is now as NTTIME; samba's garbage collection deletes the
    node once that is older than the tombstone lifetime.
    """
    dnsp = load_dnsp()
    rec = dnsp.DnssrvRpcRecord()
    rec.wType = dnsp.DNS_TYPE_TOMBSTONE
    rec.dwSerial = serial
    rec.data = (int(time.time()) + _NT_EPOCH_OFFSET) * 10000000
    return rec


def bump_soa_serial(samdb, zone_dn):
    """Raise the zone's SOA serial by one and return the new value.

    Mirrors what samba's dnsserver RPC does before every record change
    (``dnsserver_update_soa``): secondaries (AXFR) and BIND9_DLZ notifications
    only pick a change up once the serial moves. The SOA lives on the apex node
    ``DC=@``. Its value is swapped by deleting the exact old bytes and adding
    the new ones in one modify, so an SOA rewritten concurrently fails with
    ERR_NO_SUCH_ATTRIBUTE and is re-read instead of overwritten.
    """
    ldb = samba_ldb.load_ldb()
    ndr = load_ndr()
    dnsp = load_dnsp()
    apex_dn = samba_ldb.build_child_dn(samdb, "DC", "@", zone_dn)
    attempt = 0
    while True:
        res = samdb.search(base=apex_dn, scope=ldb.SCOPE_BASE, attrs=["dnsRecord"])
        soa_raw = None
        for value in res[0].get("dnsRecord") or []:
            rec = ndr.ndr_unpack(dnsp.DnssrvRpcRecord, value)
            if rec.wType == dnsp.DNS_TYPE_SOA:
                soa_raw, soa = value, rec
                break
        if soa_raw is None:
            raise logic.SambaDnsRecordError("the zone has no SOA record at its apex")
        soa.data.serial = (soa.data.serial + 1) & 0xFFFFFFFF
        soa.dwSerial = soa.data.serial
        message = ldb.Message(apex_dn)
        message.add(ldb.MessageElement([soa_raw], ldb.FLAG_MOD_DELETE, "dnsRecord"))
        message.add(ldb.MessageElement([ndr.ndr_pack(soa)], ldb.FLAG_MOD_ADD, "dnsRecord"))
        try:
            samdb.modify(message)
            return soa.data.serial
        except ldb.LdbError as err:
            attempt += 1
            if err.args[0] != ldb.ERR_NO_SUCH_ATTRIBUTE or attempt >= CAS_RETRIES:
                raise


def find_zone_dn(samdb, zone):
    """Return the DNS zone's DN, searched across the DNS partitions, or None.

    The zone name is escaped via ``ldb.binary_encode`` before it enters the
    search filter. The phantom-root control reaches the separate DNS application
    partitions (DomainDnsZones/ForestDnsZones).
    """
    ldb = samba_ldb.load_ldb()
    res = samdb.search(
        base="",
        scope=ldb.SCOPE_SUBTREE,
        expression=f"(&(objectClass=dnsZone)(name={ldb.binary_encode(zone)}))",
        attrs=["name"],
        controls=["search_options:0:2"],
    )
    return res[0].dn if len(res) > 0 else None


def list_zone_entries(samdb, zone=None):
    """Return ``(name, dn, stored)`` for dnsZone objects across the DNS partitions.

    ``stored`` holds the zone's aging properties (see
    :func:`decode_zone_properties`). With ``zone`` given, returns at most that one
    zone (escaped via ``ldb.binary_encode`` before it enters the filter);
    otherwise every zone. The phantom-root control reaches the
    DomainDnsZones/ForestDnsZones application partitions - the same search
    ``find_zone_dn`` uses.
    """
    ldb = samba_ldb.load_ldb()
    if zone is None:
        expression = "(objectClass=dnsZone)"
    else:
        expression = f"(&(objectClass=dnsZone)(name={ldb.binary_encode(zone)}))"
    res = samdb.search(
        base="",
        scope=ldb.SCOPE_SUBTREE,
        expression=expression,
        attrs=["name", "dNSProperty"],
        controls=["search_options:0:2"],
    )
    return [
        (samba_ldb.first_value(message, "name"), message.dn, decode_zone_properties(message.get("dNSProperty")))
        for message in res
    ]


def decode_zone_properties(element: Iterable[bytes] | None) -> dict[str, int]:
    """Return the aging properties a zone's ``dNSProperty`` values store, by parameter.

    Mirrors the DNS server's own read (``dns_get_zone_properties``): a value that
    does not unpack as ``dnsp.DnsProperty`` is skipped, and a later value for the
    same property wins. Properties the zone does not store are left out.
    """
    if element is None:
        return {}
    ndr = load_ndr()
    dnsp = load_dnsp()
    params = {getattr(dnsp, option.dnsp_property): option.param for option in zone_logic.ZONE_OPTIONS}
    stored = {}
    for value in element:
        try:
            prop = ndr.ndr_unpack(dnsp.DnsProperty, value)
        except RuntimeError:
            continue
        param = params.get(prop.id)
        if param is not None:
            stored[param] = prop.data
    return stored


def read_node_specs(samdb, node_dn):
    """Return the managed record specs at ``node_dn``, or None if it is absent.

    A tombstoned node (see :data:`LIVE_NODE_FILTER`) counts as absent, exactly
    as the DNS server sees it.
    """
    ldb = samba_ldb.load_ldb()
    try:
        res = samdb.search(base=node_dn, scope=ldb.SCOPE_BASE, expression=LIVE_NODE_FILTER, attrs=["dnsRecord"])
    except ldb.LdbError as err:
        if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
            return None
        raise
    if len(res) == 0:
        return None
    return _specs_from_element(res[0].get("dnsRecord"))


def read_name_specs(samdb, zone_dn, name):
    """Return the managed record specs for ``name`` in a zone, or None if absent.

    The ``name`` is placed via ``ldb.Dn.set_component`` (in build_child_dn), so DN
    metacharacters cannot inject extra components.
    """
    node_dn = samba_ldb.build_child_dn(samdb, "DC", name, zone_dn)
    return read_node_specs(samdb, node_dn)


def enumerate_zone_specs(samdb, zone_dn):
    """Return ``(name, spec)`` for every managed record in the zone.

    ``name`` is the record's name relative to the zone (``@`` for the apex,
    dotted for nested nodes like ``_ldap._tcp``).
    """
    ldb = samba_ldb.load_ldb()
    res = samdb.search(
        base=zone_dn,
        scope=ldb.SCOPE_SUBTREE,
        expression=LIVE_NODE_FILTER,
        attrs=["dnsRecord"],
    )
    pairs = []
    for message in res:
        name = _relative_name(samdb, message.dn, zone_dn)
        for spec in _specs_from_element(message.get("dnsRecord")):
            pairs.append((name, spec))
    return pairs


def _specs_from_element(element):
    """Decode a dnsRecord message element into a list of managed record specs."""
    if element is None:
        return []
    ndr = load_ndr()
    dnsp = load_dnsp()
    specs = []
    for value in element:
        spec = record_to_spec(ndr.ndr_unpack(dnsp.DnssrvRpcRecord, value))
        if spec is not None:
            specs.append(spec)
    return specs


def _relative_name(samdb, node_dn, zone_dn):
    """Return a dnsNode's DNS name relative to its zone (deepest label first)."""
    ldb = samba_ldb.load_ldb()
    relative = ldb.Dn(samdb, str(node_dn))
    relative.remove_base_components(len(zone_dn))
    return ".".join(relative.get_component_value(index) for index in range(len(relative)))


class SambaDnsRecordIO:
    """DNS record I/O over the shared LDAP connection.

    DNS records are the multi-valued ``dnsRecord`` attribute (NDR-packed
    ``dnsp.DnssrvRpcRecord``) on ``dnsNode`` objects under the zone. All reads and
    writes go through the ``SamDB`` that ``connect_samdb`` opens (GSSAPI sign+seal
    LDAP with the caller's credentials) - no RPC - the same connection base as
    the other modules. The ``samba``/``ldb`` bindings are imported lazily via the
    shared module_utils helpers, so importing this module never requires them.
    """

    def __init__(self, samdb):
        self.samdb = samdb
        self._zone_dns = {}

    def _zone_dn(self, zone):
        """Return the zone's DN (cached), or None if the zone does not exist."""
        if zone not in self._zone_dns:
            self._zone_dns[zone] = find_zone_dn(self.samdb, zone)
        return self._zone_dns[zone]

    def _node_dn(self, zone, name):
        """Build the dnsNode DN ``DC=<name>,<zone_dn>`` with the name escaped."""
        return samba_ldb.build_child_dn(self.samdb, "DC", name, self._zone_dn(zone))

    def _read_node(self, node_dn):
        """Return ``(raw dnsRecord values, tombstoned)`` of a node, or None if absent.

        Unlike the read path this deliberately sees tombstoned nodes: ``add``
        has to revive one rather than create a node that already exists.
        """
        ldb = samba_ldb.load_ldb()
        try:
            res = self.samdb.search(base=node_dn, scope=ldb.SCOPE_BASE, attrs=["dnsRecord", "dNSTombstoned"])
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                return None
            raise
        if len(res) == 0:
            return None
        element = res[0].get("dnsRecord")
        raw = list(element) if element is not None else []
        tombstoned = (samba_ldb.first_value(res[0], "dNSTombstoned") or "").upper() == "TRUE"
        return raw, tombstoned

    def zone_exists(self, zone):
        """True if the DNS zone exists."""
        return self._zone_dn(zone) is not None

    def read(self, zone, name):
        """Return the managed record specs at ``name``, or None if name is absent."""
        return read_node_specs(self.samdb, self._node_dn(zone, name))

    def _unpack(self, raw):
        """Unpack raw dnsRecord values into records (tombstones included)."""
        ndr = load_ndr()
        dnsp = load_dnsp()
        return [ndr.ndr_unpack(dnsp.DnssrvRpcRecord, value) for value in raw]

    def _live_records(self, raw):
        """Unpack raw values into records, dropping tombstones."""
        dnsp = load_dnsp()
        return [rec for rec in self._unpack(raw) if rec.wType != dnsp.DNS_TYPE_TOMBSTONE]

    def _revive(self, node_dn, raw, spec, serial):
        """Bring a tombstoned node back to life with the desired record on it.

        When the last record of a name is removed, samba keeps the dnsNode as a
        tombstone (``dNSTombstoned=TRUE`` plus a single tombstone record) instead
        of deleting it, and the DNS server never answers such a node. Merely
        appending a value would leave the flag set, so the records are replaced
        (live ones kept, the tombstone dropped, the desired one added) and the
        flag is cleared in one modify - the state samba's own
        ``dns_common_replace`` writes when it revives a node.
        """
        ldb = samba_ldb.load_ldb()
        ndr = load_ndr()
        records = [rec for rec in self._live_records(raw) if not self._matches(rec, spec)]
        records.append(build_record(spec, serial))
        message = ldb.Message(node_dn)
        message["dnsRecord"] = ldb.MessageElement(
            [ndr.ndr_pack(rec) for rec in records], ldb.FLAG_MOD_REPLACE, "dnsRecord"
        )
        message["dNSTombstoned"] = ldb.MessageElement("FALSE", ldb.FLAG_MOD_REPLACE, "dNSTombstoned")
        self.samdb.modify(message)

    def _create_node(self, node_dn, spec, serial):
        """Create a new dnsNode holding the single desired record."""
        ldb = samba_ldb.load_ldb()
        ndr = load_ndr()
        message = ldb.Message(node_dn)
        message["objectClass"] = ldb.MessageElement(["top", "dnsNode"], ldb.FLAG_MOD_ADD, "objectClass")
        message["dnsRecord"] = ldb.MessageElement(
            [ndr.ndr_pack(build_record(spec, serial))], ldb.FLAG_MOD_ADD, "dnsRecord"
        )
        self.samdb.add(message)

    def _serial(self, zone):
        """Raise the zone's SOA serial for the change about to be written; return it."""
        return bump_soa_serial(self.samdb, self._zone_dn(zone))

    def _matching_values(self, raw, spec):
        """Return the raw dnsRecord values whose record has the identity of ``spec``."""
        ndr = load_ndr()
        dnsp = load_dnsp()
        return [value for value in raw if self._matches(ndr.ndr_unpack(dnsp.DnssrvRpcRecord, value), spec)]

    @staticmethod
    def _is_tombstone(value):
        """True if a raw dnsRecord value holds a tombstone record."""
        ndr = load_ndr()
        dnsp = load_dnsp()
        return ndr.ndr_unpack(dnsp.DnssrvRpcRecord, value).wType == dnsp.DNS_TYPE_TOMBSTONE

    @staticmethod
    def _ttl(value):
        """Return the TTL stored in a raw dnsRecord value."""
        ndr = load_ndr()
        dnsp = load_dnsp()
        return ndr.ndr_unpack(dnsp.DnssrvRpcRecord, value).dwTtlSeconds

    def add(self, zone, name, spec):
        """Add the record, creating or reviving the node if needed. Returns False if present.

        An existing live node is extended with a single ``dnsRecord`` value
        (FLAG_MOD_ADD), so other records on the name - including the SOA at the
        apex - are left untouched rather than rewritten. A tombstoned node is
        revived instead (see :meth:`_revive`). The zone serial is raised right
        before the write, as samba-tool does, never for a no-op.
        """
        ldb = samba_ldb.load_ldb()
        ndr = load_ndr()
        node_dn = self._node_dn(zone, name)
        node = self._read_node(node_dn)
        serial = None
        if node is None:
            serial = self._serial(zone)
            try:
                self._create_node(node_dn, spec, serial)
                return True
            except ldb.LdbError as err:
                if err.args[0] != ldb.ERR_ENTRY_ALREADY_EXISTS:
                    raise
                # Created concurrently between the read and the add; fall through
                # to the modify path against the now-existing node.
                node = self._read_node(node_dn)
                if node is None:
                    raise
        raw, tombstoned = node
        if tombstoned:
            self._revive(node_dn, raw, spec, self._serial(zone) if serial is None else serial)
            return True
        if any(self._matches(rec, spec) for rec in self._live_records(raw)):
            return False
        if serial is None:
            serial = self._serial(zone)
        message = ldb.Message(node_dn)
        message["dnsRecord"] = ldb.MessageElement(
            [ndr.ndr_pack(build_record(spec, serial))], ldb.FLAG_MOD_ADD, "dnsRecord"
        )
        try:
            self.samdb.modify(message)
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_ATTRIBUTE_OR_VALUE_EXISTS:
                # Added concurrently with identical bytes; the desired state holds.
                return False
            raise
        return True

    def update(self, zone, name, spec):
        """Give the record with the identity of ``spec`` the desired TTL.

        Returns False if the stored TTL already matches. The old value is
        deleted and the rebuilt one added in a single modify (compare-and-swap):
        a value rewritten concurrently fails with ERR_NO_SUCH_ATTRIBUTE and the
        node is re-read rather than overwritten. A record gone meanwhile is
        added again, so the desired state holds either way.
        """
        ldb = samba_ldb.load_ldb()
        ndr = load_ndr()
        node_dn = self._node_dn(zone, name)
        attempt = 0
        while True:
            node = self._read_node(node_dn)
            if node is None or node[1]:
                return self.add(zone, name, spec)
            matched = self._matching_values(node[0], spec)
            if not matched:
                return self.add(zone, name, spec)
            if all(self._ttl(value) == spec["ttl"] for value in matched):
                return False
            serial = self._serial(zone)
            message = ldb.Message(node_dn)
            message.add(ldb.MessageElement(matched, ldb.FLAG_MOD_DELETE, "dnsRecord"))
            message.add(ldb.MessageElement(
                [ndr.ndr_pack(build_record(spec, serial))], ldb.FLAG_MOD_ADD, "dnsRecord"
            ))
            try:
                self.samdb.modify(message)
                return True
            except ldb.LdbError as err:
                attempt += 1
                if err.args[0] != ldb.ERR_NO_SUCH_ATTRIBUTE or attempt >= CAS_RETRIES:
                    raise

    def remove(self, zone, name, spec):
        """Remove the record. Returns False if it was already absent.

        Only the exact stored values of the matching record are deleted, so a
        record added concurrently on the same name survives (the attribute is
        never rewritten as a whole). When the last live record goes, the node
        is tombstoned in the same modify - a tombstone record plus
        ``dNSTombstoned=TRUE``, the state samba itself leaves behind for its
        garbage collection. A value that vanished meanwhile fails with
        ERR_NO_SUCH_ATTRIBUTE and the node is re-read.
        """
        ldb = samba_ldb.load_ldb()
        ndr = load_ndr()
        node_dn = self._node_dn(zone, name)
        attempt = 0
        while True:
            node = self._read_node(node_dn)
            if node is None or node[1]:
                return False
            raw = node[0]
            matched = self._matching_values(raw, spec)
            if not matched:
                return False
            stale = [value for value in raw if value not in matched and self._is_tombstone(value)]
            live_left = len(raw) - len(matched) - len(stale)
            serial = self._serial(zone)
            message = ldb.Message(node_dn)
            message.add(ldb.MessageElement(matched + stale, ldb.FLAG_MOD_DELETE, "dnsRecord"))
            if live_left == 0:
                message.add(ldb.MessageElement(
                    [ndr.ndr_pack(tombstone_record(serial))], ldb.FLAG_MOD_ADD, "dnsRecord"
                ))
                message["dNSTombstoned"] = ldb.MessageElement("TRUE", ldb.FLAG_MOD_REPLACE, "dNSTombstoned")
            try:
                self.samdb.modify(message)
                return True
            except ldb.LdbError as err:
                attempt += 1
                if err.args[0] != ldb.ERR_NO_SUCH_ATTRIBUTE or attempt >= CAS_RETRIES:
                    raise

    @staticmethod
    def _matches(rec, spec):
        """True if a stored record matches the desired spec (same identity)."""
        rec_spec = record_to_spec(rec)
        return rec_spec is not None and logic.records_equal(rec_spec, spec)
