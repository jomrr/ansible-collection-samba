# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage a list of organizational units in a Samba AD DC over one connection."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_ous
short_description: Manage a list of organizational units in a Samba AD DC over one connection
version_added: 2.5.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - 'Create, modify and remove a list of organizational units in a Samba Active Directory
    Domain Controller with one call: one connection and one authentication for the whole
    list, where a loop over C(jomrr.samba.samba_ou) connects and authenticates once per
    element.'
  - Each element takes the options of C(jomrr.samba.samba_ou) with the same defaults and
    validation, including I(state), and ends in the same state with the same change report
    as there.
  - The elements are handled in list order, so list a parent OU before the OUs it contains.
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
  ous:
    description:
      - The organizational units to manage, handled in list order.
      - Each element describes one organizational unit with the options of C(jomrr.samba.samba_ou).
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description:
          - The name (RDN value) of the organizational unit.
        type: str
        required: true
      path:
        description:
          - The distinguished name of the parent under which the OU lives, for example
            C(DC=example,DC=com) for a top-level OU or C(OU=Dept,DC=example,DC=com) for
            a nested one.
          - The OU's distinguished name is built as C(OU=<name>,<path>). The parent must
            already exist; missing parents are not created (no partial hierarchy is built).
        type: str
        required: true
      description:
        description:
          - A free-form description of the OU, mapped to the LDAP C(description) attribute.
          - Set to an empty string to remove the description.
        type: str
      state:
        description:
          - Whether the OU should exist (C(present)) or not (C(absent)).
          - C(absent) only removes an empty OU; if it still contains child objects the
            module fails rather than deleting them. Recursive deletion is not supported.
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
  - module: jomrr.samba.samba_ou
    description: Manage a single organizational unit.
  - module: jomrr.samba.samba_ou_info
    description: Query organizational units.
"""

EXAMPLES = r"""
- name: Manage organizational units with one connection
  jomrr.samba.samba_ous:
    server: dc1.example.com
    bind_username: Administrator
    bind_password: '{{ vault_admin_password }}'
    ous:
      - name: Staff
        path: DC=example,DC=com
        description: All staff accounts
      - name: Engineering
        path: OU=Staff,DC=example,DC=com
      - name: Obsolete
        path: DC=example,DC=com
        state: absent
"""

RETURN = r"""
ous:
  description:
    - One entry per element of I(ous), in list order.
    - When the call fails, the entries of the elements handled before the failure.
  returned: always
  type: list
  elements: dict
  contains:
    name:
      description: The I(name) of the element.
      returned: always
      type: str
    path:
      description: The I(path) of the element.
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
      sample: created
      returned: always
    ou:
      description: The resulting OU state.
      returned: always
      type: dict
      contains:
        name:
          description: The name (RDN value) of the OU.
          returned: always
          type: str
          sample: Staff
        path:
          description: The parent distinguished name.
          returned: always
          type: str
          sample: DC=example,DC=com
        state:
          description: Whether the OU exists after the run.
          returned: always
          type: str
          sample: present
        dn:
          description: The distinguished name of the OU object.
          returned: when the OU exists
          type: str
          sample: OU=Staff,DC=example,DC=com
        description:
          description: The description of the OU.
          returned: when the OU exists
          type: str
          sample: All staff accounts
changed_ous:
  description:
    - The organizational units that changed, in list order (each as its I(name), I(path)).
    - When the call fails, the ones changed before the failure; they are not taken back.
  returned: always
  type: list
  elements: dict
  sample:
    - name: Engineering
      path: OU=Staff,DC=example,DC=com
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ou_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_batch import Batch, batch_argument_spec
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb
from ansible_collections.jomrr.samba.plugins.module_utils.samba_ou_io import PlannedOuIO, SambaOuIO


def main():
    """Module entry point."""
    module = AnsibleModule(argument_spec=batch_argument_spec("ous", logic.argument_spec()), supports_check_mode=True)

    samdb = connect_samdb(module)
    ou_io = PlannedOuIO(samdb) if module.check_mode else SambaOuIO(samdb)
    batch = Batch(module, "samba_ous", "ous", lambda ou: {"name": ou["name"], "path": ou["path"]}, (logic.SambaOuError,))

    module.exit_json(**batch.run(module.params["ous"], lambda ou: logic.run_element(ou, module.check_mode, ou_io)))


if __name__ == "__main__":
    main()
