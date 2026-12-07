# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage groups in a Samba AD DC via the python bindings."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_group
short_description: Manage groups in a Samba AD DC
version_added: 0.1.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - Create, modify and remove groups in a Samba Active Directory Domain
    Controller, including their type (scope and category) and membership.
  - Talks to the directory through the native C(samba) Python bindings
    (C(samba.samdb.SamDB)), not through C(samba-tool) subprocesses.
  - The module is idempotent and supports check mode. Only options that are
    explicitly set are compared and changed; in particular the type of an
    existing group changes only when I(scope) or I(category) is given, so a
    task that merely updates the description of a built-in group such as
    C(DnsAdmins) never tries to convert it.
author:
  - Jonas Mauer (@jomrr)
requirements:
  - The C(samba) Python bindings (C(python3-samba)) on the host that runs the
    module.
options:
  name:
    description:
      - The name of the group (its C(sAMAccountName)).
    type: str
    required: true
    aliases:
      - samaccountname
  scope:
    description:
      - The group scope. Together with I(category) it determines the
        C(groupType) attribute.
      - If omitted, a new group is created as C(global) and the scope of an
        existing group is left unchanged.
    type: str
    choices:
      - global
      - domain_local
      - universal
  category:
    description:
      - The group category. Together with I(scope) it determines the
        C(groupType) attribute.
      - If omitted, a new group is created as C(security) and the category of
        an existing group is left unchanged.
    type: str
    choices:
      - security
      - distribution
  description:
    description:
      - A free-form description of the group, mapped to the LDAP C(description)
        attribute.
      - Set to an empty string to remove the description.
    type: str
  gid_number:
    description:
      - The POSIX group ID, mapped to the RFC2307 C(gidNumber) attribute.
      - Requires a domain provisioned with C(--use-rfc2307); setting it on a
        domain without RFC2307 fails before any change is made.
    type: int
  members:
    description:
      - Members of the group, each given by its C(sAMAccountName) (users,
        groups or computers) or by its distinguished name (any value that
        contains C(=), which a C(sAMAccountName) cannot). Names are resolved
        to DNs; DNs are checked to exist.
      - C(jomrr.samba.samba_group_info) returns members as distinguished
        names, so its output can be fed back here unchanged.
      - If omitted, membership is not managed at all.
      - See I(members_purge) for additive versus authoritative behaviour.
    type: list
    elements: str
  members_purge:
    description:
      - If C(false) (default), I(members) are added if missing; members not
        listed are left in place (additive).
      - If C(true), I(members) is the authoritative set; members not listed are
        removed.
    type: bool
    default: false
  path:
    description:
      - The distinguished name of the container or OU the group should live in,
        for example C(OU=Groups,DC=example,DC=com). The parent must already
        exist.
      - When omitted, the group is placed in (and, if it exists elsewhere,
        moved to) the domain's default Users container (C(CN=Users,<domain>)).
      - On an existing group a differing location triggers an idempotent move
        (rename); the comparison is a normalized DN comparison, so only a real
        change moves the object.
    type: str
  state:
    description:
      - Whether the group should exist (C(present)) or not (C(absent)).
    type: str
    default: present
    choices:
      - present
      - absent
seealso:
  - module: jomrr.samba.samba_group_info
    description: Query groups from a Samba AD DC.
notes:
  - The DC is reached over the network, so the module does not have to run on a
    domain controller. Any host with the C(samba) bindings that can reach
    O(server) over LDAP and obtain a Kerberos ticket for its realm will do;
    running on the DC itself, with O(server) pointing at it, is the simplest
    topology.
  - Creating a group is all-or-nothing. The group is added in a single
    operation, placed under I(path) with its type, description and
    I(gid_number); members are added afterwards. LDAP offers no transactions,
    so if adding a member fails, the module removes the group it just created
    and fails with the cause. Changes to an existing group are separate
    LDAP operations; if one fails, the earlier ones stay applied and a re-run
    completes the rest.
"""

EXAMPLES = r"""
- name: Ensure a global security group exists with members
  jomrr.samba.samba_group:
    name: engineers
    scope: global
    category: security
    description: Engineering staff
    members:
      - jdoe
      - asmith
    state: present

- name: Make the membership authoritative (remove anyone not listed)
  jomrr.samba.samba_group:
    name: engineers
    members:
      - jdoe
    members_purge: true

- name: Create a universal distribution group
  jomrr.samba.samba_group:
    name: announce
    scope: universal
    category: distribution

- name: Set the POSIX gid (domain provisioned with --use-rfc2307)
  jomrr.samba.samba_group:
    name: engineers
    gid_number: 10000

- name: Update the description of a built-in group (its domain-local type stays untouched)
  jomrr.samba.samba_group:
    name: DnsAdmins
    description: DNS administrators

- name: Remove a group
  jomrr.samba.samba_group:
    name: engineers
    state: absent
"""

RETURN = r"""
action:
  description:
    - The action that was performed.
    - One of C(created), C(modified), C(deleted) or C(unchanged).
  returned: success
  type: str
  sample: modified
group:
  description: The resulting group state.
  returned: success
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
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_group_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb, connection_argument_spec, run_or_fail
from ansible_collections.jomrr.samba.plugins.module_utils.samba_group_io import SambaGroupIO


def main():
    """Module entry point."""
    argument_spec = logic.argument_spec()
    argument_spec.update(connection_argument_spec())
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)

    samdb = connect_samdb(module)
    group_io = SambaGroupIO(samdb)

    result = run_or_fail(module, "samba_group", (logic.SambaGroupError,), lambda: logic.run(module.params, module.check_mode, group_io))

    module.exit_json(**result)


if __name__ == "__main__":
    main()
