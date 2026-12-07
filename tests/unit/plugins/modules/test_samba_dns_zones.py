# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Unit tests for the samba_dns_zones batch module.

``main()`` runs end to end against a faked directory, so these need no samba
bindings. Importing the module must also not require samba."""

from __future__ import annotations

import copy

import pytest
from ansible_collections.jomrr.samba.plugins.module_utils import samba_dns_zone_logic as logic
from ansible_collections.jomrr.samba.plugins.modules import samba_dns_zones

#: The aging properties samba stores on a zone created through the RPC.
CREATED = {"norefresh_interval": 168, "refresh_interval": 168, "aging": 0}
_PARAM = {option.rpc_property: option.param for option in logic.ZONE_OPTIONS}


class Directory:
    """The zones of a faked DC, plus every RPC write and connection made."""

    def __init__(self):
        self.zones = {}
        self.writes = []
        self.connections = 0


class FakeZoneIO:
    """Stateful stand-in for SambaDnsZoneIO; every write stands for an RPC call."""

    def __init__(self, directory):
        self.directory = directory

    def read_options(self, name):
        stored = self.directory.zones.get(name)
        return None if stored is None else dict(stored)

    def create(self, name, replication):
        self.directory.writes.append(("create", name, replication))
        self.directory.zones[name] = dict(CREATED)
        return True

    def delete(self, name):
        self.directory.writes.append(("delete", name))
        return self.directory.zones.pop(name, None) is not None

    def set_properties(self, name, writes):
        self.directory.writes.append(("set", name))
        for rpc_property, value in writes:
            self.directory.zones[name][_PARAM[rpc_property]] = value


def item(**given):
    """One list element with every option, as AnsibleModule hands it to the logic."""
    element = {name: option.get("default") for name, option in logic.argument_spec().items()}
    element.update(given)
    return element


@pytest.fixture
def directory(monkeypatch):
    directory = Directory()

    def connect(module):
        directory.connections += 1
        return object()

    monkeypatch.setattr(samba_dns_zones, "connect_samdb", connect)
    monkeypatch.setattr(samba_dns_zones, "SambaDnsZoneIO", lambda module, samdb: FakeZoneIO(directory))
    return directory


def seed(directory, *elements):
    """Create zones through the single module's logic."""
    for element in elements:
        logic.run(item(**element), False, FakeZoneIO(directory))
    directory.writes.clear()


#: create, modify, remove and unchanged in one list.
MIXED = [
    {"name": "new.example.com", "aging": True},
    {"name": "example.com", "refresh_interval": 96},
    {"name": "old.example.com", "state": "absent"},
    {"name": "2.0.192.in-addr.arpa"},
]


def seed_mixed(directory):
    seed(directory, {"name": "example.com"}, {"name": "old.example.com"}, {"name": "2.0.192.in-addr.arpa"})


def summary(result):
    return [(entry["name"], entry["zone"]["state"], entry["changed"]) for entry in result["zones"]]


def test_module_imports_without_samba():
    assert hasattr(samba_dns_zones, "main")


def test_mixed_list_creates_modifies_removes_and_leaves_unchanged(run_module, directory):
    seed_mixed(directory)
    result = run_module(samba_dns_zones, {"zones": MIXED})
    assert result["changed"] is True
    assert summary(result) == [
        ("new.example.com", "present", True), ("example.com", "present", True),
        ("old.example.com", "absent", True), ("2.0.192.in-addr.arpa", "present", False),
    ]
    assert result["changed_zones"] == ["new.example.com", "example.com", "old.example.com"]
    assert sorted(directory.zones) == ["2.0.192.in-addr.arpa", "example.com", "new.example.com"]
    assert directory.zones["example.com"]["refresh_interval"] == 96
    assert directory.zones["new.example.com"]["aging"] == 1
    again = run_module(samba_dns_zones, {"zones": MIXED})
    assert again["changed"] is False
    assert again["changed_zones"] == []


def test_check_mode_predicts_the_real_run_and_writes_nothing(run_module, directory):
    seed_mixed(directory)
    before = copy.deepcopy(directory.zones)
    predicted = run_module(samba_dns_zones, {"zones": MIXED}, check_mode=True)
    assert directory.writes == []
    assert directory.zones == before
    real = run_module(samba_dns_zones, {"zones": MIXED})
    assert summary(predicted) == summary(real)
    assert predicted["changed_zones"] == real["changed_zones"]


def test_each_element_reports_what_the_single_module_reports(run_module, directory):
    seed_mixed(directory)
    single_directory = copy.deepcopy(directory)
    expected = [logic.run(item(**element), False, FakeZoneIO(single_directory)) for element in MIXED]
    result = run_module(samba_dns_zones, {"zones": MIXED})
    for element, entry, single in zip(MIXED, result["zones"], expected):
        assert entry == {"name": element["name"], "changed": single["changed"], "zone": single["zone"]}
    assert [{"before": diff["before"], "after": diff["after"]} for diff in result["diff"]] == [
        single["diff"] for single in expected if single["changed"]
    ]
    assert directory.zones == single_directory.zones


def test_what_the_single_module_created_is_unchanged_for_the_batch_and_the_reverse(run_module, directory):
    elements = [{"name": "example.com", "aging": True, "refresh_interval": 96}, {"name": "forest.example.com", "replication": "forest"}]
    seed(directory, *elements)
    assert run_module(samba_dns_zones, {"zones": elements})["changed"] is False

    directory.zones.clear()
    assert run_module(samba_dns_zones, {"zones": elements})["changed"] is True
    assert [logic.run(item(**element), False, FakeZoneIO(directory))["changed"] for element in elements] == [False, False]


def test_failure_at_the_third_of_five_keeps_the_first_two_and_names_them(run_module, directory):
    zones = [{"name": name} for name in ("one.example.com", "two.example.com", "not a zone!", "four.example.com", "five.example.com")]
    result = run_module(samba_dns_zones, {"zones": zones})
    assert result["failed"] is True
    assert "element 3 (not a zone!) failed" in result["msg"]
    assert "already changed and not taken back: one.example.com, two.example.com" in result["msg"]
    assert result["changed"] is True
    assert result["changed_zones"] == ["one.example.com", "two.example.com"]
    assert sorted(directory.zones) == ["one.example.com", "two.example.com"]


def test_fifty_unchanged_elements_open_one_connection_and_no_rpc(run_module, directory):
    zones = [{"name": f"zone{number}.example.com"} for number in range(50)]
    seed(directory, *zones)
    result = run_module(samba_dns_zones, {"zones": zones})
    assert result["changed"] is False
    assert len(result["zones"]) == 50
    assert directory.connections == 1
    # Every write of the zone I/O is an RPC call; none means no RPC connection.
    assert directory.writes == []


def test_each_element_is_validated_like_the_single_module(run_module, directory):
    missing = run_module(samba_dns_zones, {"zones": [{"aging": True}]})
    assert missing["failed"] is True and "name" in missing["msg"]
    bad_choice = run_module(samba_dns_zones, {"zones": [{"name": "example.com", "replication": "site"}]})
    assert bad_choice["failed"] is True and "replication" in bad_choice["msg"]
    assert directory.connections == 0
