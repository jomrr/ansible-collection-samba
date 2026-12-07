# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""LDB access for organizational units: the read helpers samba_ou_info shares and the I/O class of the OU modules.

Imports nothing from ``samba`` directly; the lazy ldb access and the generic
``first_value`` helper come from ``samba_ldb``. This keeps importing the
module binding-free, so the unit tests run without the samba bindings.
"""

from __future__ import annotations

from ansible_collections.jomrr.samba.plugins.module_utils import samba_ldb
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ou_logic as logic

#: LDAP attributes read to build the normalized OU state. The name (RDN value)
#: and the parent come from the object DN, so only the description is read here.
OU_ATTRS = ["description"]


def message_to_state(message):
    """Map an LDB OU message to the normalized current-state dict."""
    return {
        "description": samba_ldb.first_value(message, "description"),
        "_dn": str(message.dn),
    }


class SambaOuIO:
    """LDB read/write operations for organizational units.

    The ldb bindings are imported lazily (via the shared
    ``samba_ldb.load_ldb``), so importing this module never requires them.
    DNs are built with ``ldb.Dn.set_component`` so the name value is escaped and
    cannot inject extra DN components.
    """

    def __init__(self, samdb):
        self.samdb = samdb

    def _ou_dn(self, name, path):
        """Build the OU distinguished name safely from ``name`` and ``path``."""
        try:
            parent = samba_ldb.parse_dn(self.samdb, path)
        except ValueError:
            raise logic.SambaOuError(f"path '{path}' is not a valid distinguished name")
        return samba_ldb.build_child_dn(self.samdb, "OU", name, parent)

    def parent_exists(self, path):
        """Return True if the parent container ``path`` exists (a read-only probe)."""
        try:
            parent = samba_ldb.parse_dn(self.samdb, path)
        except ValueError:
            raise logic.SambaOuError(f"path '{path}' is not a valid distinguished name")
        return samba_ldb.dn_exists(self.samdb, parent)

    def read_current(self, name, path):
        """Return the normalized current state of the OU or ``None``."""
        ldb = samba_ldb.load_ldb()
        dn = self._ou_dn(name, path)
        try:
            res = self.samdb.search(base=dn, scope=ldb.SCOPE_BASE, attrs=OU_ATTRS)
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                return None
            raise
        if len(res) == 0:
            return None
        return message_to_state(res[0])

    def create_ou(self, name, path, description):
        """Create the OU. A concurrent create or a missing parent fail cleanly."""
        ldb = samba_ldb.load_ldb()
        dn = self._ou_dn(name, path)
        try:
            self.samdb.create_ou(dn, description=description)
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_ENTRY_ALREADY_EXISTS:
                raise logic.SambaOuError(f"OU '{dn}' already exists (created concurrently?)")
            if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                raise logic.SambaOuError(
                    f"parent path '{path}' does not exist; create it first"
                )
            raise

    def set_description(self, dn, description):
        """Replace the description, or remove it when ``description`` is None.

        Removing a description that is already gone is an idempotent no-op; a
        vanished object maps to a clear error.
        """
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        if description is None:
            message["description"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "description")
        else:
            message["description"] = ldb.MessageElement(description, ldb.FLAG_MOD_REPLACE, "description")
        try:
            self.samdb.modify(message)
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                raise logic.SambaOuError(f"OU '{dn}' vanished before it could be modified")
            if description is None and err.args[0] == ldb.ERR_NO_SUCH_ATTRIBUTE:
                return
            raise

    def delete_ou(self, dn):
        """Delete an empty OU by DN.

        Returns ``False`` if it was already gone (idempotent no-op). A non-empty
        OU fails cleanly (the DC rejects deleting a non-leaf), which also covers
        the race where a child appears just before deletion; so do an OU the
        directory protects (systemFlags) and one the bind user may not delete.
        """
        ldb = samba_ldb.load_ldb()
        try:
            self.samdb.delete(ldb.Dn(self.samdb, dn))
            return True
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                return False
            if err.args[0] == ldb.ERR_NOT_ALLOWED_ON_NON_LEAF:
                raise logic.SambaOuError(f"OU '{dn}' is not empty; it contains child objects")
            if err.args[0] == ldb.ERR_UNWILLING_TO_PERFORM:
                raise logic.SambaOuError(
                    f"OU '{dn}' is protected from deletion by the directory: {samba_ldb.error_text(err)}"
                )
            if err.args[0] == ldb.ERR_INSUFFICIENT_ACCESS_RIGHTS:
                raise logic.SambaOuError(
                    f"the bind user may not delete OU '{dn}' (protected from accidental deletion, "
                    f"or missing rights): {samba_ldb.error_text(err)}"
                )
            raise


class PlannedOuIO(SambaOuIO):
    """Check-mode I/O of a batch: also knows the OUs earlier elements would create.

    In check mode nothing is written, so an OU a list creates first does not
    exist yet when a later element names it as its parent. This view counts
    such an OU as an existing parent; everything else is the real directory.
    """

    def __init__(self, samdb):
        super().__init__(samdb)
        self._planned = []

    def plan_create(self, name, path):
        """Remember that an earlier element would create this OU."""
        self._planned.append(self._ou_dn(name, path))

    def parent_exists(self, path):
        """Return True if ``path`` exists or an earlier element would create it."""
        return super().parent_exists(path) or samba_ldb.parse_dn(self.samdb, path) in self._planned
