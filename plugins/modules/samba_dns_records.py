# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage a list of DNS records in a Samba AD DC over one connection."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_dns_records
short_description: Manage a list of DNS records in a Samba AD DC over one connection
version_added: 2.5.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - 'Create, modify and remove a list of DNS records in a Samba Active Directory Domain
    Controller with one call: one connection and one authentication for the whole list,
    where a loop over C(jomrr.samba.samba_dns_record) connects and authenticates once
    per element.'
  - Each element takes the options of C(jomrr.samba.samba_dns_record) with the same defaults
    and validation, including I(state), and ends in the same state with the same change
    report as there.
  - Every record that is added, changed or removed raises the serial of its zone, as with
    the single module.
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
  records:
    description:
      - The DNS records to manage, handled in list order.
      - Each element describes one DNS record with the options of C(jomrr.samba.samba_dns_record).
    type: list
    elements: dict
    required: true
    suboptions:
      zone:
        description:
          - The DNS zone the record lives in, for example C(example.com).
          - The zone must already exist; this module does not create zones.
        type: str
        required: true
      name:
        description:
          - The record name relative to the zone, for example C(www).
          - Use C(@) for the zone apex.
        type: str
        required: true
      type:
        description:
          - The DNS record type.
        type: str
        required: true
        choices:
          - A
          - AAAA
          - CNAME
          - PTR
          - MX
          - NS
          - SRV
          - TXT
      value:
        description:
          - The record value; its meaning depends on O(records[].type).
          - For V(A) an IPv4 address, for V(AAAA) an IPv6 address.
          - For V(CNAME), V(PTR) and V(NS) the target name.
          - For V(MX) and V(SRV) the target host (combined with the structure options
            below).
          - For V(TXT) the text string (a single string is managed).
        type: str
        required: true
      preference:
        description:
          - The preference (priority) of an V(MX) record. Required for V(MX).
        type: int
      priority:
        description:
          - The priority of an V(SRV) record. Required for V(SRV).
        type: int
      weight:
        description:
          - The weight of an V(SRV) record. Required for V(SRV).
        type: int
      port:
        description:
          - The port of an V(SRV) record. Required for V(SRV).
        type: int
      ttl:
        description:
          - The time-to-live of the record, in seconds.
          - Reconciled on every run - an existing record with a different TTL is updated
            in place and reported as a change.
        type: int
        default: 900
      state:
        description:
          - Whether the record should exist (C(present)) or not (C(absent)).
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
  - module: jomrr.samba.samba_dns_record
    description: Manage a single DNS record.
  - module: jomrr.samba.samba_dns_record_info
    description: Query DNS records.
"""

EXAMPLES = r"""
- name: Manage DNS records with one connection
  jomrr.samba.samba_dns_records:
    server: dc1.example.com
    bind_username: Administrator
    bind_password: '{{ vault_admin_password }}'
    records:
      - zone: example.com
        name: www
        type: A
        value: 192.0.2.10
      - zone: example.com
        name: '@'
        type: MX
        value: mail.example.com
        preference: 10
      - zone: example.com
        name: old
        type: A
        value: 192.0.2.99
        state: absent
"""

RETURN = r"""
records:
  description:
    - One entry per element of I(records), in list order.
    - When the call fails, the entries of the elements handled before the failure.
  returned: always
  type: list
  elements: dict
  contains:
    zone:
      description: The I(zone) of the element.
      returned: always
      type: str
    name:
      description: The I(name) of the element.
      returned: always
      type: str
    type:
      description: The I(type) of the element.
      returned: always
      type: str
    value:
      description: The I(value) of the element.
      returned: always
      type: str
    changed:
      description: Whether this element changed anything.
      returned: always
      type: bool
    record:
      description: The managed record's resulting state.
      returned: always
      type: dict
      contains:
        zone:
          description: The DNS zone.
          returned: always
          type: str
          sample: example.com
        name:
          description: The record name relative to the zone.
          returned: always
          type: str
          sample: www
        type:
          description: The record type.
          returned: always
          type: str
          sample: A
        value:
          description: The record value.
          returned: always
          type: str
          sample: 192.0.2.10
        ttl:
          description: The time-to-live of the record, in seconds.
          returned: always
          type: int
          sample: 900
        state:
          description: Whether the record exists after the run.
          returned: always
          type: str
          sample: present
        preference:
          description: The MX preference (MX records only).
          returned: for MX records
          type: int
          sample: 10
        priority:
          description: The SRV priority (SRV records only).
          returned: for SRV records
          type: int
          sample: 0
        weight:
          description: The SRV weight (SRV records only).
          returned: for SRV records
          type: int
          sample: 100
        port:
          description: The SRV port (SRV records only).
          returned: for SRV records
          type: int
          sample: 389
changed_records:
  description:
    - The DNS records that changed, in list order (each as its I(zone), I(name), I(type),
      I(value)).
    - When the call fails, the ones changed before the failure; they are not taken back.
  returned: always
  type: list
  elements: dict
  sample:
    - zone: example.com
      name: www
      type: A
      value: 192.0.2.10
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_record_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_batch import Batch, batch_argument_spec
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb
from ansible_collections.jomrr.samba.plugins.module_utils.samba_dns_io import SambaDnsRecordIO


def main():
    """Module entry point."""
    module = AnsibleModule(argument_spec=batch_argument_spec("records", logic.argument_spec(), required_if=logic.REQUIRED_IF), supports_check_mode=True)

    samdb = connect_samdb(module)
    record_io = SambaDnsRecordIO(samdb)
    batch = Batch(
        module, "samba_dns_records", "records",
        lambda record: {field: record[field] for field in ("zone", "name", "type", "value")},
        (logic.SambaDnsRecordError,),
    )

    module.exit_json(**batch.run(module.params["records"], lambda record: logic.run(record, module.check_mode, record_io)))


if __name__ == "__main__":
    main()
