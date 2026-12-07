# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage a list of users in a Samba AD DC over one connection."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_users
short_description: Manage a list of users in a Samba AD DC over one connection
version_added: 2.5.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - 'Create, modify and remove a list of users in a Samba Active Directory Domain Controller
    with one call: one connection and one authentication for the whole list, where a loop
    over C(jomrr.samba.samba_user) connects and authenticates once per element.'
  - Each element takes the options of C(jomrr.samba.samba_user) with the same defaults
    and validation, including I(state), and ends in the same state with the same change
    report as there.
  - Passwords never appear in the result, the diff or an error. RV(changed_users) names
    the users that changed, so a caller can show the result without C(no_log).
  - The module is idempotent and supports check mode. Check mode predicts every element,
    also one that depends on an earlier element of the same list which only a real run
    creates.
  - The call stops at the first element that fails. Changes made for earlier elements
    are not taken back; the error names the failed element and the elements already changed.
author:
  - Jonas Mauer (@jomrr)
requirements:
  - The C(samba) Python bindings (C(python3-samba)) on the host that runs the module.
options:
  users:
    description:
      - The users to manage, handled in list order.
      - Each element describes one user with the options of C(jomrr.samba.samba_user).
    type: list
    elements: dict
    required: true
    suboptions:
      username:
        description:
          - The logon name of the user (the C(sAMAccountName)).
        type: str
        required: true
        aliases:
          - name
          - samaccountname
      given_name:
        description:
          - The given (first) name of the user, mapped to the LDAP C(givenName) attribute.
        type: str
      surname:
        description:
          - The surname (last name) of the user, mapped to the LDAP C(sn) attribute.
        type: str
      display_name:
        description:
          - The display name of the user, mapped to the LDAP C(displayName) attribute.
          - If omitted when the user is created, samba derives it from I(given_name) and
            I(surname), as C(samba-tool user create) does. An existing user's display
            name only changes when it is set explicitly.
        type: str
      email:
        description:
          - The e-mail address of the user, mapped to the LDAP C(mail) attribute.
        type: str
      description:
        description:
          - A free-form description of the user, mapped to the LDAP C(description) attribute.
        type: str
      home_directory:
        description:
          - The home folder of the user, mapped to the LDAP C(homeDirectory) attribute.
          - A UNC path such as C(\\fs1.example.com\homes\jdoe) is connected as the drive
            I(home_drive) at logon; a local path such as C(C:\Users\jdoe) is used as it
            is.
        type: str
      home_drive:
        description:
          - The drive letter the home folder is connected as at logon, for example C(H:),
            mapped to the LDAP C(homeDrive) attribute.
          - Only takes effect with a UNC path in I(home_directory).
        type: str
      uid_number:
        description:
          - The POSIX user ID, mapped to the RFC2307 C(uidNumber) attribute.
          - Requires a domain provisioned with C(--use-rfc2307); setting it on a domain
            without RFC2307 fails before any change is made.
        type: int
      gid_number:
        description:
          - The POSIX primary group ID, mapped to the RFC2307 C(gidNumber) attribute.
          - Requires a domain provisioned with C(--use-rfc2307); setting it on a domain
            without RFC2307 fails before any change is made.
        type: int
      unix_home_directory:
        description:
          - The POSIX home directory, mapped to the RFC2307 C(unixHomeDirectory) attribute.
          - Requires a domain provisioned with C(--use-rfc2307).
        type: str
      login_shell:
        description:
          - The POSIX login shell, mapped to the RFC2307 C(loginShell) attribute.
          - Requires a domain provisioned with C(--use-rfc2307).
        type: str
      gecos:
        description:
          - The POSIX GECOS field, mapped to the RFC2307 C(gecos) attribute.
          - Requires a domain provisioned with C(--use-rfc2307).
        type: str
      enabled:
        description:
          - Whether the account is enabled.
          - Mapped to the C(ACCOUNTDISABLE) bit of the C(userAccountControl) attribute.
          - If omitted, a new account is created enabled and the state of an existing
            account is left unchanged, like every other unset attribute. Set C(true) or
            C(false) explicitly to enforce a state.
        type: bool
      password:
        description:
          - The password for the account.
          - By default it is only applied when the user is created; use I(update_password)
            to also set it on an existing user.
          - It is never read back and never compared, so it never appears in the return
            value or the diff.
          - Required when a new user has to be created.
        type: str
      update_password:
        description:
          - C(on_create) (the default) only sets I(password) when the user is created;
            an existing user's password is left untouched, so repeated runs stay idempotent
            (C(changed=false)).
          - C(always) sets I(password) on every run for an existing user as well. Because
            the password cannot be read back to compare, the module then always reports
            C(changed=true) - the write itself is the change.
          - Has no effect unless I(password) is set.
        type: str
        default: on_create
        choices:
          - on_create
          - always
      path:
        description:
          - The distinguished name of the container or OU the user should live in, for
            example C(OU=Staff,DC=example,DC=com). The parent must already exist.
          - When omitted, the user is placed in (and, if it exists elsewhere, moved to)
            the domain's default Users container (C(CN=Users,<domain>)).
          - On an existing user a differing location triggers an idempotent move (rename);
            the comparison is a normalized DN comparison, so only a real change moves
            the object.
        type: str
      state:
        description:
          - Whether the user should exist (C(present)) or not (C(absent)).
        type: str
        default: present
        choices:
          - present
          - absent
notes:
  - Check mode only knows what earlier elements of the same call would create. An object
    that another task would create first (for example the OU a user is placed in) is missing
    in check mode, as it is for the single module.
  - If the same object is listed twice, check mode predicts the second element against
    the state the directory has before the call.
seealso:
  - module: jomrr.samba.samba_user
    description: Manage a single user.
  - module: jomrr.samba.samba_user_info
    description: Query users.
"""

EXAMPLES = r"""
- name: Manage users with one connection
  jomrr.samba.samba_users:
    server: dc1.example.com
    bind_username: Administrator
    bind_password: '{{ vault_admin_password }}'
    users:
      - username: jdoe
        given_name: Jane
        surname: Doe
        password: '{{ vaulted_password_jdoe }}'
      - username: asmith
        given_name: Alex
        surname: Smith
        password: '{{ vaulted_password_asmith }}'
        path: OU=Staff,DC=example,DC=com
      - username: former
        state: absent
"""

RETURN = r"""
users:
  description:
    - One entry per element of I(users), in list order.
    - When the call fails, the entries of the elements handled before the failure.
  returned: always
  type: list
  elements: dict
  contains:
    username:
      description: The I(username) of the element.
      returned: always
      type: str
    changed:
      description: Whether this element changed anything.
      returned: always
      type: bool
    action:
      description:
        - The action that was performed.
        - One of C(created), C(modified), C(deleted) or C(unchanged).
      type: str
      sample: modified
      returned: always
    user:
      description: The resulting user state.
      returned: always
      type: dict
      contains:
        username:
          description: The logon name of the user.
          returned: always
          type: str
          sample: jdoe
        state:
          description: Whether the user exists after the run.
          returned: always
          type: str
          sample: present
        dn:
          description: The distinguished name of the user object.
          returned: when the user exists
          type: str
          sample: CN=Jane Doe,CN=Users,DC=example,DC=com
        given_name:
          description: The given name of the user.
          returned: when the user exists
          type: str
          sample: Jane
        surname:
          description: The surname of the user.
          returned: when the user exists
          type: str
          sample: Doe
        display_name:
          description: The display name of the user.
          returned: when the user exists
          type: str
          sample: Jane Doe
        email:
          description: The e-mail address of the user.
          returned: when the user exists
          type: str
          sample: jane.doe@example.com
        description:
          description: The description of the user.
          returned: when the user exists
          type: str
          sample: Example user
        home_directory:
          description: The home folder (C(homeDirectory)), or null if unset.
          returned: when the user exists
          type: str
          sample: \\fs1.example.com\homes\jdoe
          version_added: 2.4.0
        home_drive:
          description: The drive letter of the home folder (C(homeDrive)), or null if
            unset.
          returned: when the user exists
          type: str
          sample: 'H:'
          version_added: 2.4.0
        uid_number:
          description: The POSIX user ID (C(uidNumber)), or null if unset.
          returned: when the user exists
          type: int
          sample: 10001
        gid_number:
          description: The POSIX primary group ID (C(gidNumber)), or null if unset.
          returned: when the user exists
          type: int
          sample: 10000
        unix_home_directory:
          description: The POSIX home directory (C(unixHomeDirectory)), or null if unset.
          returned: when the user exists
          type: str
          sample: /home/jdoe
        login_shell:
          description: The POSIX login shell (C(loginShell)), or null if unset.
          returned: when the user exists
          type: str
          sample: /bin/bash
        gecos:
          description: The POSIX GECOS field (C(gecos)), or null if unset.
          returned: when the user exists
          type: str
          sample: Jane Doe
        enabled:
          description: Whether the account is enabled.
          returned: when the user exists
          type: bool
          sample: true
changed_users:
  description:
    - The users that changed, in list order (their I(username)).
    - When the call fails, the ones changed before the failure; they are not taken back.
  returned: always
  type: list
  elements: str
  sample:
    - jdoe
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_user_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_batch import Batch, batch_argument_spec
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb
from ansible_collections.jomrr.samba.plugins.module_utils.samba_user_io import SambaUserIO


def main():
    """Module entry point."""
    module = AnsibleModule(argument_spec=batch_argument_spec("users", logic.argument_spec()), supports_check_mode=True)

    samdb = connect_samdb(module)
    user_io = SambaUserIO(samdb)
    batch = Batch(module, "samba_users", "users", lambda user: {"username": user["username"]}, (logic.SambaUserError,))

    module.exit_json(**batch.run(module.params["users"], lambda user: logic.run(user, module.check_mode, user_io)))


if __name__ == "__main__":
    main()
