# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage a list of groups in a Samba AD DC over one connection."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_groups
short_description: Manage a list of groups in a Samba AD DC over one connection
version_added: 2.5.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - 'Create, modify and remove a list of groups in a Samba Active Directory Domain Controller
    with one call: one connection and one authentication for the whole list, where a loop
    over C(jomrr.samba.samba_group) connects and authenticates once per element.'
  - Each element takes the options of C(jomrr.samba.samba_group) with the same defaults
    and validation, including I(state), and ends in the same state with the same change
    report as there.
  - All groups of the list are created, changed or removed first; memberships are settled
    afterwards. So groups of one list can name each other as members, whatever their order.
  - An element without I(members) leaves the membership of its group untouched.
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
  groups:
    description:
      - The groups to manage, handled in list order.
      - Each element describes one group with the options of C(jomrr.samba.samba_group).
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description:
          - The name of the group (its C(sAMAccountName)).
        type: str
        required: true
        aliases:
          - samaccountname
      scope:
        description:
          - The group scope. Together with I(category) it determines the C(groupType)
            attribute.
          - If omitted, a new group is created as C(global) and the scope of an existing
            group is left unchanged.
        type: str
        choices:
          - global
          - domain_local
          - universal
      category:
        description:
          - The group category. Together with I(scope) it determines the C(groupType)
            attribute.
          - If omitted, a new group is created as C(security) and the category of an existing
            group is left unchanged.
        type: str
        choices:
          - security
          - distribution
      description:
        description:
          - A free-form description of the group, mapped to the LDAP C(description) attribute.
          - Set to an empty string to remove the description.
        type: str
      gid_number:
        description:
          - The POSIX group ID, mapped to the RFC2307 C(gidNumber) attribute.
          - Requires a domain provisioned with C(--use-rfc2307); setting it on a domain
            without RFC2307 fails before any change is made.
        type: int
      members:
        description:
          - Members of the group, each given by its C(sAMAccountName) (users, groups or
            computers) or by its distinguished name (any value that contains C(=), which
            a C(sAMAccountName) cannot). Names are resolved to DNs; DNs are checked to
            exist.
          - C(jomrr.samba.samba_group_info) returns members as distinguished names, so
            its output can be fed back here unchanged.
          - If omitted, membership is not managed at all.
          - See I(members_purge) for additive versus authoritative behaviour.
        type: list
        elements: str
      members_purge:
        description:
          - If C(false) (default), I(members) are added if missing; members not listed
            are left in place (additive).
          - If C(true), I(members) is the authoritative set; members not listed are removed.
        type: bool
        default: false
      path:
        description:
          - The distinguished name of the container or OU the group should live in, for
            example C(OU=Groups,DC=example,DC=com). The parent must already exist.
          - When omitted, the group is placed in (and, if it exists elsewhere, moved to)
            the domain's default Users container (C(CN=Users,<domain>)).
          - On an existing group a differing location triggers an idempotent move (rename);
            the comparison is a normalized DN comparison, so only a real change moves
            the object.
        type: str
      state:
        description:
          - Whether the group should exist (C(present)) or not (C(absent)).
        type: str
        default: present
        choices:
          - present
          - absent
notes:
  - A group the first pass creates stays in place when settling its members fails afterwards;
    the single module would remove it again. A re-run completes the membership.
  - Check mode only knows what earlier elements of the same call would create. An object
    that another task would create first (for example the OU a user is placed in) is missing
    in check mode, as it is for the single module.
  - If the same object is listed twice, check mode predicts the second element against
    the state the directory has before the call.
seealso:
  - module: jomrr.samba.samba_group
    description: Manage a single group.
  - module: jomrr.samba.samba_group_info
    description: Query groups.
"""

EXAMPLES = r"""
- name: Manage groups with one connection
  jomrr.samba.samba_groups:
    server: dc1.example.com
    bind_username: Administrator
    bind_password: '{{ vault_admin_password }}'
    groups:
      - name: staff
        members:
          - engineers
          - jdoe
      - name: engineers
        description: Engineering staff
        members:
          - asmith
        members_purge: true
      - name: obsolete
        state: absent
"""

RETURN = r"""
groups:
  description:
    - One entry per element of I(groups), in list order.
    - When the call fails, the entries of the elements handled before the failure.
  returned: always
  type: list
  elements: dict
  contains:
    name:
      description: The I(name) of the element.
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
    group:
      description: The resulting group state.
      returned: always
      type: dict
      contains:
        name:
          description: The name of the group.
          returned: always
          type: str
          sample: engineers
        state:
          description: Whether the group exists after the run.
          returned: always
          type: str
          sample: present
        dn:
          description: The distinguished name of the group object.
          returned: when the group exists
          type: str
          sample: CN=engineers,CN=Users,DC=example,DC=com
        scope:
          description: The group scope.
          returned: when the group exists
          type: str
          sample: global
        category:
          description: The group category.
          returned: when the group exists
          type: str
          sample: security
        description:
          description: The description of the group.
          returned: when the group exists
          type: str
          sample: Engineering staff
        gid_number:
          description: The POSIX group ID (C(gidNumber)), or null if unset.
          returned: when the group exists
          type: int
          sample: 10000
        members:
          description: The distinguished names of the group members.
          returned: when the group exists
          type: list
          elements: str
          sample:
            - CN=Jane Doe,CN=Users,DC=example,DC=com
changed_groups:
  description:
    - The groups that changed, in list order (their I(name)).
    - When the call fails, the ones changed before the failure; they are not taken back.
  returned: always
  type: list
  elements: str
  sample:
    - engineers
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_group_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_batch import Batch, batch_argument_spec
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb
from ansible_collections.jomrr.samba.plugins.module_utils.samba_group_io import PlannedGroupIO, SambaGroupIO


def main():
    """Module entry point."""
    module = AnsibleModule(argument_spec=batch_argument_spec("groups", logic.argument_spec()), supports_check_mode=True)

    samdb = connect_samdb(module)
    group_io = PlannedGroupIO(samdb) if module.check_mode else SambaGroupIO(samdb)
    batch = Batch(module, "samba_groups", "groups", lambda group: {"name": group["name"]}, (logic.SambaGroupError,))

    module.exit_json(**logic.run_list(batch, module.params["groups"], module.check_mode, group_io))


if __name__ == "__main__":
    main()
