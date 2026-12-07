# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage a list of DNS zones in a Samba AD DC over one connection."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_dns_zones
short_description: Manage a list of DNS zones in a Samba AD DC over one connection
version_added: 2.5.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - 'Create, modify and remove a list of DNS zones in a Samba Active Directory Domain
    Controller with one call: one connection and one authentication for the whole list,
    where a loop over C(jomrr.samba.samba_dns_zone) connects and authenticates once per
    element.'
  - Each element takes the options of C(jomrr.samba.samba_dns_zone) with the same defaults
    and validation, including I(state), and ends in the same state with the same change
    report as there.
  - Zones are read over the LDAP connection; the DNS management RPC connection is opened
    once, and only when a zone has to be created, changed or removed.
  - The module is idempotent and supports check mode. Check mode predicts every element,
    also one that depends on an earlier element of the same list which only a real run
    creates.
  - The call stops at the first element that fails. Changes made for earlier elements
    are not taken back; the error names the failed element and the elements already changed.
author:
  - Jonas Mauer (@jomrr)
requirements:
  - The C(samba) Python bindings (C(python3-samba)) on the host that runs the module,
    with the DC's C(dnsserver) RPC reachable from it.
options:
  zones:
    description:
      - The DNS zones to manage, handled in list order.
      - Each element describes one DNS zone with the options of C(jomrr.samba.samba_dns_zone).
    type: list
    elements: dict
    required: true
    suboptions:
      aging:
        description:
          - Enable record aging (C(samba-tool dns zoneoptions --aging)).
          - A dynamic record not refreshed within O(zones[].norefresh_interval) plus O(zones[].refresh_interval)
            becomes eligible for scavenging.
          - Not managed if omitted. Requires O(zones[].state=present).
        type: bool
      name:
        description:
          - The zone name, for example C(example.com) for a forward zone or C(2.0.192.in-addr.arpa)
            for a reverse zone.
        type: str
        required: true
      norefresh_interval:
        description:
          - No-refresh interval in hours (C(--norefreshinterval)); within it an update
            does not refresh a record's time stamp.
          - C(0) to C(87600); C(0) selects the DC's default.
          - Not managed if omitted. Requires O(zones[].state=present).
        type: int
      refresh_interval:
        description:
          - Refresh interval in hours (C(--refreshinterval)), following the no-refresh
            interval.
          - C(0) to C(87600); C(0) selects the DC's default.
          - Not managed if omitted. Requires O(zones[].state=present).
        type: int
      replication:
        description:
          - The replication scope of the zone, selected by the directory partition it
            is created in C(domain) for domain-wide or C(forest) for forest-wide replication.
          - This is applied only when the zone is created. It is fixed at creation; for
            an existing zone the module ensures existence only and does not change the
            replication scope.
        type: str
        default: domain
        choices:
          - domain
          - forest
      state:
        description:
          - Whether the zone should exist (C(present)) or not (C(absent)).
          - C(absent) deletes the zone B(and every record it contains); there is no emptiness
            check. If the zone does not exist it is a no-op.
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
  - module: jomrr.samba.samba_dns_zone
    description: Manage a single DNS zone.
  - module: jomrr.samba.samba_dns_zone_info
    description: Query DNS zones.
"""

EXAMPLES = r"""
- name: Manage DNS zones with one connection
  jomrr.samba.samba_dns_zones:
    server: dc1.example.com
    bind_username: Administrator
    bind_password: '{{ vault_admin_password }}'
    zones:
      - name: example.com
      - name: 2.0.192.in-addr.arpa
        aging: true
        norefresh_interval: 168
        refresh_interval: 168
      - name: old.example.com
        state: absent
"""

RETURN = r"""
zones:
  description:
    - One entry per element of I(zones), in list order.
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
    zone:
      description: The resulting zone state.
      returned: always
      type: dict
      contains:
        name:
          description: The zone name.
          returned: always
          type: str
          sample: example.com
        state:
          description: Whether the zone exists after the run.
          returned: always
          type: str
          sample: present
        replication:
          description: The requested replication scope.
          returned: when the zone is present
          type: str
          sample: domain
        aging:
          description:
            - Whether record aging is enabled.
            - C(null) in check mode if the zone would be created and O(zones[].aging) is not set.
          returned: when the zone is present
          type: bool
          sample: true
          version_added: 2.1.0
        norefresh_interval:
          description:
            - The no-refresh interval in hours; C(0) is the DC's default.
            - C(null) in check mode if the zone would be created and O(zones[].norefresh_interval)
              is not set.
          returned: when the zone is present
          type: int
          sample: 168
          version_added: 2.1.0
        refresh_interval:
          description:
            - The refresh interval in hours; C(0) is the DC's default.
            - C(null) in check mode if the zone would be created and O(zones[].refresh_interval)
              is not set.
          returned: when the zone is present
          type: int
          sample: 168
          version_added: 2.1.0
changed_zones:
  description:
    - The DNS zones that changed, in list order (their I(name)).
    - When the call fails, the ones changed before the failure; they are not taken back.
  returned: always
  type: list
  elements: str
  sample:
    - example.com
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_zone_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_batch import Batch, batch_argument_spec
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb
from ansible_collections.jomrr.samba.plugins.module_utils.samba_dns_conn import SambaDnsZoneIO


def main():
    """Module entry point."""
    module = AnsibleModule(argument_spec=batch_argument_spec("zones", logic.argument_spec()), supports_check_mode=True)

    samdb = connect_samdb(module)
    zone_io = SambaDnsZoneIO(module, samdb)
    batch = Batch(module, "samba_dns_zones", "zones", lambda zone: {"name": zone["name"]}, (logic.SambaDnsZoneError,))

    module.exit_json(**batch.run(module.params["zones"], lambda zone: logic.run(zone, module.check_mode, zone_io)))


if __name__ == "__main__":
    main()
