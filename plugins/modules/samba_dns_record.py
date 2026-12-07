# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Ansible module to manage DNS records in a Samba AD DC."""

from __future__ import annotations

DOCUMENTATION = r"""
module: samba_dns_record
short_description: Manage DNS records in a Samba AD DC
version_added: 0.1.0
extends_documentation_fragment:
  - jomrr.samba.connection
description:
  - Create and remove DNS records (A, AAAA, CNAME, PTR, MX, TXT, SRV, NS) in a
    Samba Active Directory Domain Controller's internal DNS.
  - Talks to the directory through the native C(samba) Python bindings
    (C(samba.samdb.SamDB) over LDAP), not through C(samba-tool) subprocesses.
  - A record is identified by its zone, name, type and value (including the
    full structure for MX and SRV). Only that single record is managed; other
    records of the same name and type but a different value are left untouched.
  - The TTL is not part of the identity. A matching record whose TTL differs
    from O(ttl) is updated in place.
  - Every change raises the zone's SOA serial, as C(samba-tool dns) does, so
    secondaries (zone transfers) and BIND9_DLZ notifications pick it up.
  - The module is idempotent and supports check mode.
author:
  - Jonas Mauer (@jomrr)
requirements:
  - The C(samba) Python bindings (C(python3-samba)) on the host that runs the
    module.
options:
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
    choices: [A, AAAA, CNAME, PTR, MX, NS, SRV, TXT]
  value:
    description:
      - The record value; its meaning depends on O(type).
      - For V(A) an IPv4 address, for V(AAAA) an IPv6 address.
      - For V(CNAME), V(PTR) and V(NS) the target name.
      - For V(MX) and V(SRV) the target host (combined with the structure
        options below).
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
      - Reconciled on every run - an existing record with a different TTL is
        updated in place and reported as a change.
    type: int
    default: 900
  state:
    description:
      - Whether the record should exist (C(present)) or not (C(absent)).
    type: str
    default: present
    choices: [present, absent]
seealso:
  - module: jomrr.samba.samba_dns_record_info
    description: Query DNS records from a Samba AD DC.
  - module: jomrr.samba.samba_dns_zone
    description: Manage the DNS zone a record lives in.
notes:
  - The DC is reached over the network, so the module does not have to run on a
    domain controller. Any host with the C(samba) bindings that can reach
    O(server) over LDAP and obtain a Kerberos ticket for its realm will do;
    running on the DC itself, with O(server) pointing at it, is the simplest
    topology.
  - The zone must already exist; managing zones is out of scope for this module.
  - Removing the last record of a name leaves a tombstoned node behind, the
    same state C(samba-tool dns delete) produces; Samba's garbage collection
    removes it later.
"""

EXAMPLES = r"""
- name: Ensure an A record exists
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: www
    type: A
    value: 192.0.2.10
    state: present

- name: Ensure an AAAA record exists
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: www
    type: AAAA
    value: 2001:db8::10
    state: present

- name: Ensure a CNAME record exists
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: ftp
    type: CNAME
    value: www.example.com

- name: Ensure an MX record exists
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: "@"
    type: MX
    value: mail.example.com
    preference: 10

- name: Ensure an SRV record exists
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: _ldap._tcp
    type: SRV
    value: dc1.example.com
    priority: 0
    weight: 100
    port: 389

- name: Ensure a TXT record exists
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: "@"
    type: TXT
    value: "v=spf1 -all"

- name: Remove an A record
  jomrr.samba.samba_dns_record:
    zone: example.com
    name: old
    type: A
    value: 192.0.2.99
    state: absent
"""

RETURN = r"""
record:
  description: The managed record's resulting state.
  returned: success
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
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_record_logic as logic
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import connect_samdb, connection_argument_spec, run_or_fail
from ansible_collections.jomrr.samba.plugins.module_utils.samba_dns_io import SambaDnsRecordIO


def main():
    """Module entry point."""
    argument_spec = logic.argument_spec()
    argument_spec.update(connection_argument_spec())
    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_if=logic.REQUIRED_IF,
    )

    samdb = connect_samdb(module)
    record_io = SambaDnsRecordIO(samdb)

    result = run_or_fail(module, "samba_dns_record", (logic.SambaDnsRecordError,), lambda: logic.run(module.params, module.check_mode, record_io))

    module.exit_json(**result)


if __name__ == "__main__":
    main()
