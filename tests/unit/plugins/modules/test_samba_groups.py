# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Unit tests for the samba_groups batch module.

``main()`` runs end to end against a faked directory, so these need no samba
bindings. Importing the module must also not require samba."""

from __future__ import annotations

import copy

import pytest
from ansible_collections.jomrr.samba.plugins.module_utils import samba_group_io, samba_ldb
from ansible_collections.jomrr.samba.plugins.module_utils import samba_group_logic as logic
from ansible_collections.jomrr.samba.plugins.modules import samba_groups

USERS_DN = "CN=Users,DC=example,DC=com"


def dn_of(name):
    return f"CN={name},{USERS_DN}"


class Directory:
    """The groups and accounts of a faked directory, plus every write and connection made."""

    def __init__(self):
        self.groups = {}
        self.accounts = {"jdoe", "asmith", "bwayne"}
        self.writes = []
        self.connections = 0
        #: Groups whose creation the directory refuses (to test a failing element).
        self.refused = set()


class FakeGroupIO:
    """Stateful stand-in for SambaGroupIO and its check-mode view."""

    def __init__(self, directory):
        self.directory = directory
        self.planned = {}

    def _by_dn(self, dn):
        return next(group for group in self.directory.groups.values() if group["_dn"] == dn)

    def read_current(self, name):
        group = self.directory.groups.get(name.lower())
        return None if group is None else copy.deepcopy(group)

    def rfc2307_provisioned(self):
        return True

    def plan_create(self, name, path):
        self.planned[name.lower()] = f"CN={name},{path or USERS_DN}"

    def resolve_members(self, members):
        known = {name: group["_dn"] for name, group in self.directory.groups.items()}
        known.update({account: dn_of(account) for account in self.directory.accounts})
        known.update(self.planned)
        by_dn = {dn.lower(): dn for dn in known.values()}
        found = {member: by_dn.get(member.lower()) if "=" in member else known.get(member.lower()) for member in members}
        missing = [member for member in members if found[member] is None]
        if missing:
            raise logic.SambaGroupError("members not found: {}".format(", ".join(missing)))
        return [found[member] for member in members]

    def create_group(self, name, group_type_value, description, path, gid_number):
        if name in self.directory.refused:
            raise logic.SambaGroupError(f"group '{name}' already exists (created concurrently?)")
        self.directory.writes.append(("create_group", name))
        self.directory.groups[name.lower()] = {
            "description": description, "group_type": group_type_value, "gid_number": gid_number, "members": [],
            "_dn": f"CN={name},{path or USERS_DN}",
        }

    def set_description(self, dn, description):
        self.directory.writes.append(("set_description", dn))
        self._by_dn(dn)["description"] = description

    def set_group_type(self, dn, group_type_value):
        self.directory.writes.append(("set_group_type", dn))
        self._by_dn(dn)["group_type"] = group_type_value

    def set_gid_number(self, dn, gid_number):
        self.directory.writes.append(("set_gid_number", dn))
        self._by_dn(dn)["gid_number"] = gid_number

    def add_member(self, group_dn, member_dn):
        self.directory.writes.append(("add_member", group_dn, member_dn))
        self._by_dn(group_dn)["members"].append(member_dn)
        return True

    def remove_member(self, group_dn, member_dn):
        self.directory.writes.append(("remove_member", group_dn, member_dn))
        self._by_dn(group_dn)["members"].remove(member_dn)
        return True

    def delete(self, dn):
        self.directory.writes.append(("delete", dn))
        group = self._by_dn(dn)
        self.directory.groups = {name: other for name, other in self.directory.groups.items() if other is not group}
        return True

    def needs_move(self, current_dn, path):
        return False

    def parent_exists(self, path):
        return True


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

    monkeypatch.setattr(samba_groups, "connect_samdb", connect)
    monkeypatch.setattr(samba_groups, "SambaGroupIO", lambda samdb: FakeGroupIO(directory))
    monkeypatch.setattr(samba_groups, "PlannedGroupIO", lambda samdb: FakeGroupIO(directory))
    return directory


def seed(directory, *elements):
    """Create groups through the single module's logic."""
    for element in elements:
        logic.run(item(**element), False, FakeGroupIO(directory))
    directory.writes.clear()


#: create (with members), modify, remove and unchanged in one list.
MIXED = [
    {"name": "newteam", "description": "fresh", "members": ["jdoe"]},
    {"name": "engineers", "description": "Engineering", "members": ["asmith"]},
    {"name": "obsolete", "state": "absent"},
    {"name": "same", "members": ["jdoe"]},
]


def seed_mixed(directory):
    seed(directory, {"name": "engineers"}, {"name": "obsolete"}, {"name": "same", "members": ["jdoe"]})


def summary(result):
    return [(entry["name"], entry["action"], entry["changed"]) for entry in result["groups"]]


def members_of(directory, name):
    return sorted(directory.groups[name]["members"])


def test_module_imports_without_samba():
    assert hasattr(samba_groups, "main")


def test_mixed_list_creates_modifies_removes_and_leaves_unchanged(run_module, directory):
    seed_mixed(directory)
    result = run_module(samba_groups, {"groups": MIXED})
    assert result["changed"] is True
    assert summary(result) == [
        ("newteam", "created", True), ("engineers", "modified", True), ("obsolete", "deleted", True), ("same", "unchanged", False),
    ]
    assert result["changed_groups"] == ["newteam", "engineers", "obsolete"]
    assert sorted(directory.groups) == ["engineers", "newteam", "same"]
    assert members_of(directory, "newteam") == [dn_of("jdoe")]
    assert directory.groups["engineers"]["description"] == "Engineering"
    again = run_module(samba_groups, {"groups": MIXED})
    assert again["changed"] is False
    assert again["changed_groups"] == []


def test_check_mode_predicts_the_real_run_and_writes_nothing(run_module, directory):
    seed_mixed(directory)
    before = copy.deepcopy(directory.groups)
    predicted = run_module(samba_groups, {"groups": MIXED}, check_mode=True)
    assert directory.writes == []
    assert directory.groups == before
    real = run_module(samba_groups, {"groups": MIXED})
    assert summary(predicted) == summary(real)
    assert predicted["changed_groups"] == real["changed_groups"]
    assert predicted["diff"] == real["diff"]


def test_an_earlier_group_can_name_a_later_one_as_member(run_module, directory):
    groups = [{"name": "staff", "members": ["engineers", "jdoe"]}, {"name": "engineers", "members": ["asmith"]}]
    predicted = run_module(samba_groups, {"groups": groups}, check_mode=True)
    assert directory.groups == {}
    assert summary(predicted) == [("staff", "created", True), ("engineers", "created", True)]
    assert predicted["groups"][0]["group"]["members"] == sorted([dn_of("engineers"), dn_of("jdoe")])

    real = run_module(samba_groups, {"groups": groups})
    assert summary(real) == summary(predicted)
    assert real["diff"] == predicted["diff"]
    assert members_of(directory, "staff") == sorted([dn_of("engineers"), dn_of("jdoe")])
    # All groups exist before the first membership is written.
    kinds = [write[0] for write in directory.writes]
    assert kinds.index("add_member") > max(index for index, kind in enumerate(kinds) if kind == "create_group")
    assert run_module(samba_groups, {"groups": groups})["changed"] is False


def test_members_purge_applies_per_element_and_no_members_leaves_them_alone(run_module, directory):
    for name in ("additive", "exact", "untouched"):
        seed(directory, {"name": name, "members": ["jdoe", "asmith"]})
    groups = [
        {"name": "additive", "members": ["bwayne"]},
        {"name": "exact", "members": ["bwayne"], "members_purge": True},
        {"name": "untouched", "description": "members not managed here", "members_purge": True},
    ]
    result = run_module(samba_groups, {"groups": groups})
    assert summary(result) == [("additive", "modified", True), ("exact", "modified", True), ("untouched", "modified", True)]
    assert members_of(directory, "additive") == sorted(dn_of(name) for name in ("jdoe", "asmith", "bwayne"))
    assert members_of(directory, "exact") == [dn_of("bwayne")]
    assert members_of(directory, "untouched") == sorted(dn_of(name) for name in ("jdoe", "asmith"))
    assert run_module(samba_groups, {"groups": groups})["changed"] is False


def test_each_element_reports_what_the_single_module_reports(run_module, directory):
    seed_mixed(directory)
    single_directory = copy.deepcopy(directory)
    expected = [logic.run(item(**element), False, FakeGroupIO(single_directory)) for element in MIXED]
    result = run_module(samba_groups, {"groups": MIXED})
    for element, entry, single in zip(MIXED, result["groups"], expected):
        assert entry == {"name": element["name"], "changed": single["changed"], "action": single["action"], "group": single["group"]}
    assert [{"before": diff["before"], "after": diff["after"]} for diff in result["diff"]] == [
        single["diff"] for single in expected if single["changed"]
    ]
    assert directory.groups == single_directory.groups


def test_what_the_single_module_created_is_unchanged_for_the_batch_and_the_reverse(run_module, directory):
    elements = [{"name": "engineers", "description": "Engineering", "members": ["asmith"]}, {"name": "staff", "members": ["engineers"]}]
    seed(directory, *elements)
    assert run_module(samba_groups, {"groups": elements})["changed"] is False

    directory.groups.clear()
    assert run_module(samba_groups, {"groups": elements})["changed"] is True
    assert [logic.run(item(**element), False, FakeGroupIO(directory))["changed"] for element in elements] == [False, False]


def test_failure_at_the_third_of_five_keeps_the_first_two_and_names_them(run_module, directory):
    directory.refused.add("three")
    groups = [{"name": name} for name in ("one", "two", "three", "four", "five")]
    result = run_module(samba_groups, {"groups": groups})
    assert result["failed"] is True
    assert "element 3 (three) failed" in result["msg"]
    assert "already changed and not taken back: one, two" in result["msg"]
    assert result["changed"] is True
    assert result["changed_groups"] == ["one", "two"]
    assert summary(result) == [("one", "created", True), ("two", "created", True)]
    assert sorted(directory.groups) == ["one", "two"]


def test_a_membership_that_fails_leaves_the_created_groups_and_reports_them(run_module, directory):
    groups = [{"name": "one", "members": ["jdoe"]}, {"name": "two", "members": ["nobody"]}, {"name": "three"}]
    result = run_module(samba_groups, {"groups": groups})
    assert result["failed"] is True
    assert "element 2 (two) failed: members not found: nobody" in result["msg"]
    # The first pass created all three; nothing is taken back.
    assert result["changed_groups"] == ["one", "two", "three"]
    assert sorted(directory.groups) == ["one", "three", "two"]
    assert members_of(directory, "one") == [dn_of("jdoe")]


def test_fifty_unchanged_elements_open_one_connection(run_module, directory):
    groups = [{"name": f"group{number}", "members": ["jdoe"]} for number in range(50)]
    seed(directory, *groups)
    result = run_module(samba_groups, {"groups": groups})
    assert result["changed"] is False
    assert len(result["groups"]) == 50
    assert directory.connections == 1
    assert directory.writes == []


def test_each_element_is_validated_like_the_single_module(run_module, directory):
    seed(directory, {"name": "engineers"})
    aliased = run_module(samba_groups, {"groups": [{"samaccountname": "engineers"}]})
    assert summary(aliased) == [("engineers", "unchanged", False)]
    missing = run_module(samba_groups, {"groups": [{"description": "nameless"}]})
    assert missing["failed"] is True and "name" in missing["msg"]
    bad_choice = run_module(samba_groups, {"groups": [{"name": "x", "scope": "planetary"}]})
    assert bad_choice["failed"] is True and "scope" in bad_choice["msg"]


def test_planned_io_resolves_a_group_the_list_would_create(monkeypatch):
    monkeypatch.setattr(samba_ldb, "parse_dn", lambda samdb, text: text.lower())
    monkeypatch.setattr(samba_ldb, "build_child_dn", lambda samdb, attr, name, parent: f"{attr}={name},{parent}".lower())
    monkeypatch.setattr(samba_group_io.SambaGroupIO, "_default_container_dn", lambda self: USERS_DN.lower())
    asked = []

    def real_resolve(self, members):
        asked.append(list(members))
        return [dn_of(member) for member in members]

    monkeypatch.setattr(samba_group_io.SambaGroupIO, "resolve_members", real_resolve)
    planned = samba_group_io.PlannedGroupIO(samdb=None)
    planned.plan_create("Engineers", None)
    planned.plan_create("ops", "OU=Teams,DC=example,DC=com")
    resolved = planned.resolve_members(["jdoe", "engineers", "CN=ops,OU=Teams,DC=example,DC=com", "asmith"])
    # Only the members the list does not create are looked up in the directory.
    assert asked == [["jdoe", "asmith"]]
    assert resolved == [dn_of("jdoe"), dn_of("Engineers").lower(), "cn=ops,ou=teams,dc=example,dc=com", dn_of("asmith")]
