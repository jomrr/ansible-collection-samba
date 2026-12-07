# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""LDB access for groups: the read helpers samba_group_info shares and the I/O class of the group modules.

Imports nothing from ``samba`` directly; the lazy ldb access and the generic
``first_value`` helper come from ``samba_ldb``. This keeps importing the
module binding-free, so the unit tests run without the samba bindings.
"""

from __future__ import annotations

from ansible_collections.jomrr.samba.plugins.module_utils import samba_group_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ldb

#: LDAP attributes read to build the normalized group state.
GROUP_ATTRS = ["sAMAccountName", "groupType", "description", "gidNumber", "member"]


def message_to_state(message):
    """Map an LDB group message to the normalized current-state dict."""
    group_type_raw = samba_ldb.first_value(message, "groupType")
    members_element = message.get("member")
    members = [str(value) for value in members_element] if members_element is not None else []
    return {
        "description": samba_ldb.first_value(message, "description"),
        "gid_number": samba_ldb.int_value(message, "gidNumber"),
        "group_type": int(group_type_raw) if group_type_raw is not None else 0,
        "members": members,
        "_dn": str(message.dn),
    }


class SambaGroupIO(samba_ldb.SambaObjectIO):
    """LDB read/write operations for groups.

    The shared modify, delete and move operations come from
    :class:`samba_ldb.SambaObjectIO`; the samba/ldb bindings are imported lazily
    (via ``samba_ldb.load_ldb``), so importing this module never requires them.
    """

    error_cls = logic.SambaGroupError
    noun = "group"

    def read_current(self, name):
        """Return the normalized current state of group ``name`` or ``None``."""
        ldb = samba_ldb.load_ldb()
        expression = f"(&(objectClass=group)(sAMAccountName={ldb.binary_encode(name)}))"
        res = self.samdb.search(
            base=self.samdb.domain_dn(),
            scope=ldb.SCOPE_SUBTREE,
            expression=expression,
            attrs=GROUP_ATTRS,
        )
        if len(res) == 0:
            return None
        return message_to_state(res[0])

    #: Names resolved per LDAP search; keeps the OR filter of a large member
    #: list bounded.
    _RESOLVE_BATCH = 200

    def resolve_members(self, members):
        """Resolve member references to DNs.

        A member is a sAMAccountName or, when it contains ``=`` (a character a
        sAMAccountName cannot hold), a distinguished name - the form
        samba_group_info returns, so its output can be fed back. Names are
        resolved with one search per batch (an OR filter, every name escaped)
        instead of one per member; DNs are checked with one base-scoped read
        each and taken in the directory's own spelling. The DNs come back in
        the order given; members that do not exist are reported together in
        one error. sAMAccountName matches case-insensitively, so results are
        mapped back by lower-cased name, which is why that attribute (and only
        it) is requested.
        """
        ldb = samba_ldb.load_ldb()
        wanted = list(dict.fromkeys(members))
        found = {}
        names = []
        for member in wanted:
            if "=" not in member:
                names.append(member)
                continue
            try:
                dn = samba_ldb.parse_dn(self.samdb, member)
            except ValueError:
                raise logic.SambaGroupError(f"member '{member}' is not a valid distinguished name")
            stored = samba_ldb.lookup_dn(self.samdb, dn)
            if stored is not None:
                found[member.lower()] = stored
        for start in range(0, len(names), self._RESOLVE_BATCH):
            batch = names[start:start + self._RESOLVE_BATCH]
            expression = "(|{})".format("".join(
                f"(sAMAccountName={ldb.binary_encode(member)})" for member in batch
            ))
            res = self.samdb.search(
                base=self.samdb.domain_dn(),
                scope=ldb.SCOPE_SUBTREE,
                expression=expression,
                attrs=["sAMAccountName"],
            )
            for message in res:
                account = samba_ldb.first_value(message, "sAMAccountName") or ""
                found[account.lower()] = str(message.dn)
        missing = [member for member in wanted if member.lower() not in found]
        if missing:
            raise logic.SambaGroupError("members not found: {}".format(", ".join(missing)))
        return [found[member.lower()] for member in members]

    def create_group(self, name, group_type_value, description, path, gid_number):
        """Create the group with one ``newgroup`` call.

        The group is placed under ``path`` and gets its type, description and
        gidNumber on the add itself; nothing is renamed or modified afterwards
        for these. A concurrent creation is turned into a clear error.
        """
        ldb = samba_ldb.load_ldb()
        try:
            self.samdb.newgroup(
                name, groupou=self.container_below_domain(path), grouptype=group_type_value,
                description=description, gidnumber=gid_number,
            )
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_ENTRY_ALREADY_EXISTS:
                raise logic.SambaGroupError(
                    f"group '{name}' already exists (created concurrently?)"
                )
            raise

    def set_description(self, dn, description):
        """Replace the description, or remove it when ``description`` is None.

        Removing a description that is already gone is an idempotent no-op; a
        vanished object fails cleanly.
        """
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        if description is None:
            message["description"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "description")
        else:
            message["description"] = ldb.MessageElement(description, ldb.FLAG_MOD_REPLACE, "description")
        try:
            self._modify(message, dn)
        except ldb.LdbError as err:
            if description is not None or err.args[0] != ldb.ERR_NO_SUCH_ATTRIBUTE:
                raise

    def set_gid_number(self, dn, gid_number):
        """Replace the gidNumber (RFC2307 POSIX gid), written as decimal text.

        Fails cleanly if the object was removed (concurrent delete) before the
        modify reached the DC.
        """
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        message["gidNumber"] = ldb.MessageElement(str(gid_number), ldb.FLAG_MOD_REPLACE, "gidNumber")
        self._modify(message, dn)

    def set_group_type(self, dn, group_type_value):
        """Replace the groupType. A rejected scope/category change fails cleanly."""
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        message["groupType"] = ldb.MessageElement(
            logic.normalise_int32(group_type_value), ldb.FLAG_MOD_REPLACE, "groupType"
        )
        try:
            self._modify(message, dn)
        except ldb.LdbError as err:
            if err.args[0] in (ldb.ERR_UNWILLING_TO_PERFORM, ldb.ERR_CONSTRAINT_VIOLATION):
                raise logic.SambaGroupError(
                    f"samba rejected the scope/category change for group '{dn}'"
                )
            raise

    def add_member(self, group_dn, member_dn):
        """Add a member DN. Returns False if it was already a member (no-op)."""
        return self._member_op(group_dn, member_dn, add=True)

    def remove_member(self, group_dn, member_dn):
        """Remove a member DN. Returns False if it was already absent (no-op)."""
        return self._member_op(group_dn, member_dn, add=False)

    def _member_op(self, group_dn, member_dn, add):
        """Add or remove one member; concurrent-change races become no-ops."""
        ldb = samba_ldb.load_ldb()
        flag = ldb.FLAG_MOD_ADD if add else ldb.FLAG_MOD_DELETE
        already = ldb.ERR_ATTRIBUTE_OR_VALUE_EXISTS if add else ldb.ERR_NO_SUCH_ATTRIBUTE
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, group_dn)
        message["member"] = ldb.MessageElement(member_dn, flag, "member")
        try:
            self.samdb.modify(message)
            return True
        except ldb.LdbError as err:
            if err.args[0] == already:
                return False
            if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                raise logic.SambaGroupError(f"group '{group_dn}' vanished before its membership could be changed")
            raise


class PlannedGroupIO(SambaGroupIO):
    """Check-mode I/O of a batch: also knows the groups earlier elements would create.

    In check mode nothing is written, so a group the list creates does not
    exist yet when another element names it as a member. This view resolves
    such a member to the DN the group would get; everything else is the real
    directory.
    """

    def __init__(self, samdb):
        super().__init__(samdb)
        self._planned = {}

    def plan_create(self, name, path):
        """Remember that the list would create this group under ``path``."""
        self._planned[name.lower()] = samba_ldb.build_child_dn(self.samdb, "CN", name, self._desired_parent(path))

    def _planned_dn(self, member):
        """Return the DN of a planned group ``member`` names, or None."""
        if "=" not in member:
            planned = self._planned.get(member.lower())
            return None if planned is None else str(planned)
        try:
            wanted = samba_ldb.parse_dn(self.samdb, member)
        except ValueError:
            return None
        return next((str(planned) for planned in self._planned.values() if planned == wanted), None)

    def resolve_members(self, members):
        """Resolve members, taking the groups the list would create as existing."""
        planned = {member: self._planned_dn(member) for member in members}
        real = iter(super().resolve_members([member for member in members if planned[member] is None]))
        return [planned[member] if planned[member] is not None else next(real) for member in members]
