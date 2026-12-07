# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Unit tests for the samba_dns_records batch module.

``main()`` runs end to end against a faked directory, so these need no samba
bindings. Importing the module must also not require samba."""

from __future__ import annotations

import copy

import pytest
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_record_logic as logic
from ansible_collections.jomrr.samba.plugins.modules import samba_dns_records

ZONE = "example.com"


class Directory:
    """The records of a faked directory, plus every write and connection made."""

    def __init__(self):
        self.zones = {ZONE}
        self.records = {}
        self.writes = []
        self.connections = 0


class FakeRecordIO:
    """Stateful stand-in for SambaDnsRecordIO."""

    def __init__(self, directory):
        self.directory = directory

    def zone_exists(self, zone):
        return zone in self.directory.zones

    def read(self, zone, name):
        return [dict(spec) for spec in self.directory.records.get((zone, name), [])] or None

    def add(self, zone, name, spec):
        self.directory.writes.append(("add", name, spec["type"], spec["value"]))
        self.directory.records.setdefault((zone, name), []).append(dict(spec))
        return True

    def update(self, zone, name, spec):
        self.directory.writes.append(("update", name, spec["type"], spec["value"]))
        for entry in self.directory.records[(zone, name)]:
            if logic.records_equal(spec, entry):
                entry["ttl"] = spec["ttl"]
        return True

    def remove(self, zone, name, spec):
        self.directory.writes.append(("remove", name, spec["type"], spec["value"]))
        kept = [entry for entry in self.directory.records[(zone, name)] if not logic.records_equal(spec, entry)]
        self.directory.records[(zone, name)] = kept
        return True


def item(**given):
    """One list element with every option, as AnsibleModule hands it to the logic."""
    element = {name: option.get("default") for name, option in logic.argument_spec().items()}
    element.update(given)
    return element


def record(name, rtype, value, **over):
    return {"zone": ZONE, "name": name, "type": rtype, "value": value, **over}


def identity(element):
    return {field: element[field] for field in ("zone", "name", "type", "value")}


@pytest.fixture
def directory(monkeypatch):
    directory = Directory()

    def connect(module):
        directory.connections += 1
        return object()

    monkeypatch.setattr(samba_dns_records, "connect_samdb", connect)
    monkeypatch.setattr(samba_dns_records, "SambaDnsRecordIO", lambda samdb: FakeRecordIO(directory))
    return directory


def seed(directory, *elements):
    """Create records through the single module's logic."""
    for element in elements:
        logic.run(item(**element), False, FakeRecordIO(directory))
    directory.writes.clear()


#: create, modify (TTL), remove and unchanged in one list.
MIXED = [
    record("www", "A", "192.0.2.10"),
    record("mail", "A", "192.0.2.25", ttl=3600),
    record("old", "A", "192.0.2.99", state="absent"),
    record("@", "MX", "mail.example.com", preference=10),
]


def seed_mixed(directory):
    seed(directory, record("mail", "A", "192.0.2.25"), record("old", "A", "192.0.2.99"), record("@", "MX", "mail.example.com", preference=10))


def summary(result):
    return [(entry["name"], entry["record"]["state"], entry["changed"]) for entry in result["records"]]


def test_module_imports_without_samba():
    assert hasattr(samba_dns_records, "main")


def test_mixed_list_creates_modifies_removes_and_leaves_unchanged(run_module, directory):
    seed_mixed(directory)
    result = run_module(samba_dns_records, {"records": MIXED})
    assert result["changed"] is True
    assert summary(result) == [("www", "present", True), ("mail", "present", True), ("old", "absent", True), ("@", "present", False)]
    assert result["changed_records"] == [identity(element) for element in MIXED[:3]]
    assert [kind for kind, *rest in directory.writes] == ["add", "update", "remove"]
    assert directory.records[(ZONE, "mail")][0]["ttl"] == 3600
    assert directory.records[(ZONE, "old")] == []
    again = run_module(samba_dns_records, {"records": MIXED})
    assert again["changed"] is False
    assert again["changed_records"] == []


def test_check_mode_predicts_the_real_run_and_writes_nothing(run_module, directory):
    seed_mixed(directory)
    before = copy.deepcopy(directory.records)
    predicted = run_module(samba_dns_records, {"records": MIXED}, check_mode=True)
    assert directory.writes == []
    assert directory.records == before
    real = run_module(samba_dns_records, {"records": MIXED})
    assert predicted == real


def test_each_element_reports_what_the_single_module_reports(run_module, directory):
    seed_mixed(directory)
    single_directory = copy.deepcopy(directory)
    expected = [logic.run(item(**element), False, FakeRecordIO(single_directory)) for element in MIXED]
    result = run_module(samba_dns_records, {"records": MIXED})
    for element, entry, single in zip(MIXED, result["records"], expected):
        assert entry == {**identity(element), "changed": single["changed"], "record": single["record"]}
    assert [{"before": diff["before"], "after": diff["after"]} for diff in result["diff"]] == [
        single["diff"] for single in expected if single["changed"]
    ]
    assert result["diff"][0]["before_header"] == "example.com www A 192.0.2.10"
    assert directory.records == single_directory.records


def test_what_the_single_module_created_is_unchanged_for_the_batch_and_the_reverse(run_module, directory):
    elements = [
        record("www", "A", "192.0.2.10"), record("www", "A", "192.0.2.11"),
        record("_ldap._tcp", "SRV", "dc1.example.com", priority=0, weight=100, port=389),
    ]
    seed(directory, *elements)
    assert run_module(samba_dns_records, {"records": elements})["changed"] is False

    directory.records.clear()
    assert run_module(samba_dns_records, {"records": elements})["changed"] is True
    assert [logic.run(item(**element), False, FakeRecordIO(directory))["changed"] for element in elements] == [False, False, False]


def test_failure_at_the_third_of_five_keeps_the_first_two_and_names_them(run_module, directory):
    records = [
        record("one", "A", "192.0.2.1"), record("two", "A", "192.0.2.2"),
        {"zone": "missing.example.com", "name": "three", "type": "A", "value": "192.0.2.3"},
        record("four", "A", "192.0.2.4"), record("five", "A", "192.0.2.5"),
    ]
    result = run_module(samba_dns_records, {"records": records})
    assert result["failed"] is True
    assert "element 3 (missing.example.com three A 192.0.2.3) failed: zone 'missing.example.com' does not exist" in result["msg"]
    assert "already changed and not taken back: example.com one A 192.0.2.1, example.com two A 192.0.2.2" in result["msg"]
    assert result["changed"] is True
    assert result["changed_records"] == [identity(element) for element in records[:2]]
    assert sorted(name for zone, name in directory.records) == ["one", "two"]


def test_fifty_unchanged_elements_open_one_connection(run_module, directory):
    records = [record(f"host{number}", "A", f"192.0.2.{number + 1}") for number in range(50)]
    seed(directory, *records)
    result = run_module(samba_dns_records, {"records": records})
    assert result["changed"] is False
    assert len(result["records"]) == 50
    assert directory.connections == 1
    assert directory.writes == []


def test_each_element_is_validated_like_the_single_module(run_module, directory):
    # The single module's required_if applies to each element.
    no_preference = run_module(samba_dns_records, {"records": [record("www", "A", "192.0.2.10"), record("@", "MX", "mail.example.com")]})
    assert no_preference["failed"] is True and "preference" in no_preference["msg"]
    no_port = run_module(samba_dns_records, {"records": [record("_ldap._tcp", "SRV", "dc1.example.com", priority=0, weight=100)]})
    assert no_port["failed"] is True and "port" in no_port["msg"]
    bad_type = run_module(samba_dns_records, {"records": [record("www", "SPF", "x")]})
    assert bad_type["failed"] is True and "type" in bad_type["msg"]
    assert directory.connections == 0
    assert directory.writes == []
