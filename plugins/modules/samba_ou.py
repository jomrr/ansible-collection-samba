# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage organizational units in a Samba AD DC."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_ou
short_description: Manage organizational units in a Samba AD DC
version_added: 0.1.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - Create, modify and remove organizational units (OUs) in a Samba Active
    Directory Domain Controller.
  - Talks to the directory through the native C(samba) Python bindings
    (C(samba.samdb.SamDB)), not through C(samba-tool) subprocesses.
  - The module is idempotent and supports check mode.
author:
  - Jonas Mauer (@jomrr)
requirements:
  - The C(samba) Python bindings (C(python3-samba)) on the host that runs the
    module.
options:
  name:
    description:
      - The name (RDN value) of the organizational unit.
    type: str
    required: true
  path:
    description:
      - The distinguished name of the parent under which the OU lives, for
        example C(DC=example,DC=com) for a top-level OU or
        C(OU=Dept,DC=example,DC=com) for a nested one.
      - The OU's distinguished name is built as C(OU=<name>,<path>). The parent
        must already exist; missing parents are not created (no partial
        hierarchy is built).
    type: str
    required: true
  description:
    description:
      - A free-form description of the OU, mapped to the LDAP C(description)
        attribute.
      - Set to an empty string to remove the description.
    type: str
  state:
    description:
      - Whether the OU should exist (C(present)) or not (C(absent)).
      - C(absent) only removes an empty OU; if it still contains child objects
        the module fails rather than deleting them. Recursive deletion is not
        supported.
    type: str
    default: present
    choices:
      - present
      - absent
seealso:
  - module: jomrr.samba.samba_ou_info
    description: Query organizational units from a Samba AD DC.
notes:
  - The DC is reached over the network, so the module does not have to run on a
    domain controller. Any host with the C(samba) bindings that can reach
    O(server) over LDAP and obtain a Kerberos ticket for its realm will do;
    running on the DC itself, with O(server) pointing at it, is the simplest
    topology.
"""

EXAMPLES = r"""
- name: Ensure a top-level OU exists
  jomrr.samba.samba_ou:
    name: Staff
    path: DC=example,DC=com
    description: All staff accounts
    state: present

- name: Ensure a nested OU exists (its parent must already exist)
  jomrr.samba.samba_ou:
    name: Engineering
    path: OU=Staff,DC=example,DC=com
    state: present

- name: Remove an empty OU
  jomrr.samba.samba_ou:
    name: Engineering
    path: OU=Staff,DC=example,DC=com
    state: absent
"""

RETURN = r"""
action:
  description:
    - The action that was performed.
    - One of C(created), C(modified), C(deleted) or C(unchanged).
  returned: success
  type: str
  sample: created
ou:
  description: The resulting OU state.
  returned: success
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
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ou_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb, connection_argument_spec, run_or_fail
from ansible_collections.jomrr.samba.plugins.module_utils.samba_ou_io import SambaOuIO


def main():
    """Module entry point."""
    argument_spec = logic.argument_spec()
    argument_spec.update(connection_argument_spec())
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)

    samdb = connect_samdb(module)
    ou_io = SambaOuIO(samdb)

    result = run_or_fail(module, "samba_ou", (logic.SambaOuError,), lambda: logic.run(module.params, module.check_mode, ou_io))

    module.exit_json(**result)


if __name__ == "__main__":
    main()
