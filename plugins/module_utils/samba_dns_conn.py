# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""DNS management RPC connection, zone operations and the I/O class of the zone modules.

Zone create/delete and zone properties go through the C(dnsserver) RPC
(C(DnssrvOperation2)) - unlike DNS records, which use the local LDB. The RPC is
authenticated with the same explicit caller credentials as the LDAP connection
(GSSAPI, in-memory ccache) and is sealed. All ``samba`` imports are lazy.
"""

from __future__ import annotations

import importlib
from typing import Any

from ansible_collections.jomrr.samba.plugins.module_utils import samba_conn, samba_dns_io, samba_ldb
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_zone_logic as logic


def _load(name):
    """Import and return a module lazily."""
    return importlib.import_module(name)


def connect_dnsserver(module):
    """Open a sealed dnsserver RPC connection with the caller's GSSAPI credentials.

    Returns ``(conn, server)``. Fails the module cleanly (without echoing any
    credential) if the RPC server is unreachable.
    """
    dnsserver = _load("samba.dcerpc.dnsserver")
    param = _load("samba.param")
    load_parm = param.LoadParm()
    load_parm.load_default()
    creds = samba_conn.build_credentials(module)
    server = module.params["server"]
    try:
        conn = dnsserver.dnsserver(f"ncacn_ip_tcp:{server}[seal]", load_parm, creds)
    except RuntimeError:
        module.fail_json(
            msg=f"could not connect to the DNS RPC server at '{server}'; verify the "
                "server, credentials and realm"
        )
    return conn, server


def create_zone(conn, server, name, replication):
    """Create an AD-integrated primary zone (forward or reverse, per the name).

    ``replication`` is ``domain`` or ``forest`` (the directory partition / scope).
    Secure dynamic updates are enabled afterwards, matching ``samba-tool``.
    Returns ``False`` if the zone already exists (idempotent no-op / TOCTOU race).
    """
    dnsserver = _load("samba.dcerpc.dnsserver")
    dnsp = _load("samba.dcerpc.dnsp")
    werror = _load("samba.werror")
    werror_error = _load("samba").WERRORError

    info = dnsserver.DNS_RPC_ZONE_CREATE_INFO_LONGHORN()
    info.pszZoneName = name
    info.dwZoneType = dnsp.DNS_ZONE_TYPE_PRIMARY
    info.fAging = 0
    info.fDsIntegrated = 1
    info.fLoadExisting = 1
    info.dwDpFlags = (
        dnsserver.DNS_DP_FOREST_DEFAULT if replication == "forest" else dnsserver.DNS_DP_DOMAIN_DEFAULT
    )
    version = dnsserver.DNS_CLIENT_VERSION_LONGHORN
    try:
        conn.DnssrvOperation2(version, 0, server, None, 0, "ZoneCreate",
                              dnsserver.DNSSRV_TYPEID_ZONE_CREATE, info)
    except werror_error as err:
        if err.args[0] == werror.WERR_DNS_ERROR_ZONE_ALREADY_EXISTS:
            return False
        raise

    set_zone_property(conn, server, name, "AllowUpdate", dnsp.DNS_ZONE_UPDATE_SECURE)
    return True


def set_zone_property(conn: Any, server: str, zone: str, property_name: str, value: int) -> None:
    """Set one DWORD zone property through ``ResetDwordProperty``.

    The one write path for zone properties, the operation ``samba-tool dns
    zoneoptions`` uses. A refusal is reported with the property and the zone.
    """
    dnsserver = _load("samba.dcerpc.dnsserver")
    werror_error = _load("samba").WERRORError
    name_and_param = dnsserver.DNS_RPC_NAME_AND_PARAM()
    name_and_param.pszNodeName = property_name
    name_and_param.dwParam = value
    try:
        conn.DnssrvOperation2(dnsserver.DNS_CLIENT_VERSION_LONGHORN, 0, server, zone, 0, "ResetDwordProperty",
                              dnsserver.DNSSRV_TYPEID_NAME_AND_PARAM, name_and_param)
    except werror_error as err:
        raise logic.SambaDnsZoneError(
            f"could not set {property_name} to {value} on zone '{zone}': {samba_ldb.error_text(err)}"
        ) from err


def delete_zone(conn, server, name):
    """Delete a zone and all the records it contains.

    Returns ``False`` if the zone did not exist (idempotent no-op / TOCTOU race).
    """
    dnsserver = _load("samba.dcerpc.dnsserver")
    werror = _load("samba.werror")
    werror_error = _load("samba").WERRORError
    try:
        conn.DnssrvOperation2(dnsserver.DNS_CLIENT_VERSION_LONGHORN, 0, server, name, 0,
                              "DeleteZoneFromDs", dnsserver.DNSSRV_TYPEID_NULL, None)
    except werror_error as err:
        if err.args[0] == werror.WERR_DNS_ERROR_ZONE_DOES_NOT_EXIST:
            return False
        raise
    return True


class SambaDnsZoneIO:
    """Zone I/O: state via local LDB; create, delete and options via the dnsserver RPC.

    The RPC connection (caller credentials) is opened lazily, only when a write
    is actually performed - check-mode and idempotent runs touch the LDB only.
    All samba access goes through the shared lazy-import helpers.
    """

    def __init__(self, module, samdb):
        self.module = module
        self.samdb = samdb
        self._conn = None
        self._server = None

    def _rpc(self):
        if self._conn is None:
            self._conn, self._server = connect_dnsserver(self.module)
        return self._conn

    def read_options(self, name: str) -> dict[str, int] | None:
        """Return the zone's stored aging properties, or None if it does not exist."""
        entries = samba_dns_io.list_zone_entries(self.samdb, name)
        return entries[0][2] if entries else None

    def create(self, name, replication):
        """Create the zone; return False if it already existed (race)."""
        return create_zone(self._rpc(), self._server, name, replication)

    def delete(self, name):
        """Delete the zone; return False if it was already gone (race)."""
        return delete_zone(self._rpc(), self._server, name)

    def set_properties(self, name: str, writes: list[tuple[str, int]]) -> None:
        """Write the zone properties in the given order."""
        conn = self._rpc()
        for property_name, value in writes:
            set_zone_property(conn, self._server, name, property_name, value)
