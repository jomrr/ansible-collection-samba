# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""User attribute mapping shared by the user modules, and the I/O class of the writing ones.

Only the user-specific part lives here: which attributes make up a user and how
an LDB message maps to the normalized state. The generic LDB and DN helpers are
in ``samba_ldb``. Imports nothing from ``samba``, so importing this module never
requires the bindings.
"""

from __future__ import annotations

from typing import ClassVar

from ansible_collections.jomrr.samba.plugins.module_utils import samba_ldb
from ansible_collections.jomrr.samba.plugins.module_utils import samba_user_logic as logic

#: LDAP attributes read to build the normalized user state.
USER_ATTRS = [
    "sAMAccountName",
    "givenName",
    "sn",
    "displayName",
    "mail",
    "description",
    "homeDirectory",
    "homeDrive",
    "uidNumber",
    "gidNumber",
    "unixHomeDirectory",
    "loginShell",
    "gecos",
    "userAccountControl",
]


def message_to_state(message):
    """Map an LDB user message to the normalized current-state dict."""
    uac_raw = samba_ldb.first_value(message, "userAccountControl")
    uac = int(uac_raw) if uac_raw is not None else 0
    return {
        "given_name": samba_ldb.first_value(message, "givenName"),
        "surname": samba_ldb.first_value(message, "sn"),
        "display_name": samba_ldb.first_value(message, "displayName"),
        "email": samba_ldb.first_value(message, "mail"),
        "description": samba_ldb.first_value(message, "description"),
        "home_directory": samba_ldb.first_value(message, "homeDirectory"),
        "home_drive": samba_ldb.first_value(message, "homeDrive"),
        "uid_number": samba_ldb.int_value(message, "uidNumber"),
        "gid_number": samba_ldb.int_value(message, "gidNumber"),
        "unix_home_directory": samba_ldb.first_value(message, "unixHomeDirectory"),
        "login_shell": samba_ldb.first_value(message, "loginShell"),
        "gecos": samba_ldb.first_value(message, "gecos"),
        "enabled": not bool(uac & logic.UAC_ACCOUNTDISABLE),
        "_dn": str(message.dn),
        "_uac": uac,
    }


class SambaUserIO(samba_ldb.SambaObjectIO):
    """LDB read/write operations for users.

    The shared modify, delete and move operations come from
    :class:`samba_ldb.SambaObjectIO`. The ``samba``/``ldb`` bindings are
    imported lazily (via ``samba_ldb.load_ldb``), so importing this module never
    requires them (keeping the static sanity phase green).
    """

    error_cls = logic.SambaUserError
    noun = "user"

    def read_current(self, username):
        """Return the normalized current state of ``username`` or ``None``."""
        ldb = samba_ldb.load_ldb()
        # objectCategory=person keeps computer accounts (also objectClass=user)
        # out, the same match samba_user_info uses.
        expression = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={ldb.binary_encode(username)}))"
        res = self.samdb.search(
            base=self.samdb.domain_dn(),
            scope=ldb.SCOPE_SUBTREE,
            expression=expression,
            attrs=USER_ATTRS,
        )
        if len(res) == 0:
            return None
        return message_to_state(res[0])

    #: Module attributes samba's ``newuser`` sets on the add, mapped to its
    #: keyword arguments (the logic's ``CREATE_ATTRS``).
    _NEWUSER_KWARGS: ClassVar[dict[str, str]] = {
        "given_name": "givenname",
        "surname": "surname",
        "email": "mailaddress",
        "description": "description",
        "home_directory": "homedirectory",
        "home_drive": "homedrive",
        "uid_number": "uidnumber",
        "gid_number": "gidnumber",
        "unix_home_directory": "unixhome",
        "login_shell": "loginshell",
        "gecos": "gecos",
    }

    def create_user(self, username, password, path, attrs):
        """Create the user with one ``newuser`` call.

        The account is placed under ``path`` and gets the names, mail,
        description, home folder and POSIX attributes on the add itself; samba
        sets the password inside its own cleanup guard. Nothing is renamed or
        modified afterwards for these. A concurrent creation (the object already exists
        at write time) is turned into a clear error instead of a raw traceback.
        """
        ldb = samba_ldb.load_ldb()
        kwargs = {self._NEWUSER_KWARGS[name]: value for name, value in attrs.items()}
        try:
            self.samdb.newuser(username, password, userou=self.container_below_domain(path), **kwargs)
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_ENTRY_ALREADY_EXISTS:
                raise logic.SambaUserError(
                    f"user '{username}' already exists (created concurrently?)"
                )
            raise

    def apply_attrs(self, dn, attr_changes):
        """Replace or remove the given scalar attributes on the user object.

        Values are written as text (LDB stores the integer POSIX attributes as
        decimal strings too); ``None`` removes the attribute (the caller's
        empty string). Fails cleanly if the object was removed (concurrent
        delete) before the modify reached the DC.
        """
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        replaced = False
        clears = []
        for name, value in attr_changes.items():
            ldap_attr = logic.ATTR_TO_LDAP[name]
            if value is None:
                clears.append(ldap_attr)
                continue
            message[ldap_attr] = ldb.MessageElement(str(value), ldb.FLAG_MOD_REPLACE, ldap_attr)
            replaced = True
        if replaced:
            self._modify(message, dn)
        for ldap_attr in clears:
            self._clear_attr(dn, ldap_attr)

    def _clear_attr(self, dn, ldap_attr):
        """Remove an attribute; one that is already gone is an idempotent no-op."""
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        message[ldap_attr] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, ldap_attr)
        try:
            self._modify(message, dn)
        except ldb.LdbError as err:
            if err.args[0] != ldb.ERR_NO_SUCH_ATTRIBUTE:
                raise

    def set_enabled(self, dn, current_uac, enabled):
        """Toggle the ACCOUNTDISABLE bit of ``userAccountControl``.

        Fails cleanly if the object was removed (concurrent delete) before the
        modify reached the DC.
        """
        ldb = samba_ldb.load_ldb()
        if enabled:
            new_uac = current_uac & ~logic.UAC_ACCOUNTDISABLE
        else:
            new_uac = current_uac | logic.UAC_ACCOUNTDISABLE
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        message["userAccountControl"] = ldb.MessageElement(
            str(new_uac), ldb.FLAG_MOD_REPLACE, "userAccountControl"
        )
        self._modify(message, dn)

    def set_password(self, dn, password):
        """Set the password of an existing user.

        Writes ``unicodePwd`` the way samba's ``setpassword`` does (the quoted
        UTF-16 form; the DC enforces the password policy), but by DN: a user
        removed concurrently surfaces as ERR_NO_SUCH_OBJECT and a policy
        rejection as ERR_CONSTRAINT_VIOLATION, both reported cleanly instead
        of as tracebacks (``setpassword`` itself raises a plain Exception for
        a missing user). The password never appears in a message.
        """
        ldb = samba_ldb.load_ldb()
        message = ldb.Message()
        message.dn = ldb.Dn(self.samdb, dn)
        message["unicodePwd"] = ldb.MessageElement(
            (f'"{password}"').encode("utf-16-le"), ldb.FLAG_MOD_REPLACE, "unicodePwd"
        )
        try:
            self._modify(message, dn)
        except ldb.LdbError as err:
            if err.args[0] == ldb.ERR_CONSTRAINT_VIOLATION:
                raise logic.SambaUserError(
                    f"the domain password policy rejected the new password for '{dn}'"
                )
            raise
