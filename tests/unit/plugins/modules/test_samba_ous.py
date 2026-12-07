# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Unit tests for the samba_ous batch module.

``main()`` runs end to end against a faked directory, so these need no samba
bindings. Importing the module must also not require samba."""

from __future__ import annotations

import copy

import pytest
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ldb, samba_ou_io
from ansible_collections.jomrr.samba.plugins.module_utils import samba_ou_logic as logic
from ansible_collections.jomrr.samba.plugins.modules import samba_ous

BASE = "DC=example,DC=com"


class Directory:
    """The OUs of a faked directory, plus every write and connection made."""

    def __init__(self):
        self.ous = {}
        self.writes = []
        self.connections = 0


class FakeOuIO:
    """Stateful stand-in for SambaOuIO and its check-mode view."""

    def __init__(self, directory):
        self.directory = directory
        self.planned = set()

    @staticmethod
    def _dn(name, path):
        return f"OU={name},{path}"

    def read_current(self, name, path):
        ou = self.directory.ous.get(self._dn(name, path).lower())
        return None if ou is None else dict(ou)

    def parent_exists(self, path):
        return path == BASE or path.lower() in self.directory.ous or path.lower() in self.planned

    def plan_create(self, name, path):
        self.planned.add(self._dn(name, path).lower())

    def create_ou(self, name, path, description):
        self.directory.writes.append(("create_ou", name))
        dn = self._dn(name, path)
        self.directory.ous[dn.lower()] = {"description": description, "_dn": dn}

    def set_description(self, dn, description):
        self.directory.writes.append(("set_description", dn))
        self.directory.ous[dn.lower()]["description"] = description

    def delete_ou(self, dn):
        self.directory.writes.append(("delete_ou", dn))
        if any(other.endswith("," + dn.lower()) for other in self.directory.ous):
            raise logic.SambaOuError(f"OU '{dn}' is not empty; it contains child objects")
        return self.directory.ous.pop(dn.lower(), None) is not None


def item(name, path=BASE, **over):
    """One list element with every option, as AnsibleModule hands it to the logic."""
    element = {"name": name, "path": path, "description": None, "state": "present"}
    element.update(over)
    return element


@pytest.fixture
def directory(monkeypatch):
    directory = Directory()

    def connect(module):
        directory.connections += 1
        return object()

    monkeypatch.setattr(samba_ous, "connect_samdb", connect)
    monkeypatch.setattr(samba_ous, "SambaOuIO", lambda samdb: FakeOuIO(directory))
    monkeypatch.setattr(samba_ous, "PlannedOuIO", lambda samdb: FakeOuIO(directory))
    return directory


def seed(directory, *elements):
    """Create OUs through the single module's logic."""
    for element in elements:
        logic.run(element, False, FakeOuIO(directory))
    directory.writes.clear()


#: create, modify, remove and unchanged in one list.
MIXED = [
    {"name": "New", "path": BASE, "description": "fresh"},
    {"name": "Staff", "path": BASE, "description": "All staff"},
    {"name": "Gone", "path": BASE, "state": "absent"},
    {"name": "Same", "path": BASE, "description": "as is"},
]


def seed_mixed(directory):
    seed(directory, item("Staff"), item("Gone"), item("Same", description="as is"))


def test_module_imports_without_samba():
    assert hasattr(samba_ous, "main")


def test_mixed_list_creates_modifies_removes_and_leaves_unchanged(run_module, directory):
    seed_mixed(directory)
    result = run_module(samba_ous, {"ous": MIXED})
    assert result["changed"] is True
    assert [(entry["name"], entry["action"], entry["changed"]) for entry in result["ous"]] == [
        ("New", "created", True), ("Staff", "modified", True), ("Gone", "deleted", True), ("Same", "unchanged", False),
    ]
    assert result["changed_ous"] == [{"name": "New", "path": BASE}, {"name": "Staff", "path": BASE}, {"name": "Gone", "path": BASE}]
    assert result["ous"][1]["ou"]["description"] == "All staff"
    assert sorted(directory.ous) == sorted(f"ou={name},{BASE}".lower() for name in ("new", "staff", "same"))
    # A second run finds nothing to do.
    again = run_module(samba_ous, {"ous": MIXED})
    assert again["changed"] is False
    assert again["changed_ous"] == []


def test_check_mode_predicts_the_real_run_and_writes_nothing(run_module, directory):
    seed_mixed(directory)
    before = copy.deepcopy(directory.ous)
    predicted = run_module(samba_ous, {"ous": MIXED}, check_mode=True)
    assert directory.writes == []
    assert directory.ous == before
    real = run_module(samba_ous, {"ous": MIXED})
    assert [(e["name"], e["action"], e["changed"]) for e in predicted["ous"]] == [(e["name"], e["action"], e["changed"]) for e in real["ous"]]
    assert predicted["changed_ous"] == real["changed_ous"]
    assert predicted["diff"] == real["diff"]


def test_check_mode_predicts_a_child_of_an_ou_the_list_creates_first(run_module, directory):
    ous = [{"name": "Dept", "path": BASE}, {"name": "Team", "path": f"OU=Dept,{BASE}"}, {"name": "Desk", "path": f"OU=Team,OU=Dept,{BASE}"}]
    predicted = run_module(samba_ous, {"ous": ous}, check_mode=True)
    assert [entry["action"] for entry in predicted["ous"]] == ["created", "created", "created"]
    assert directory.ous == {}
    real = run_module(samba_ous, {"ous": ous})
    assert [entry["action"] for entry in real["ous"]] == ["created", "created", "created"]


def test_a_child_listed_before_its_parent_fails_in_check_mode_as_in_a_real_run(run_module, directory):
    ous = [{"name": "Team", "path": f"OU=Dept,{BASE}"}, {"name": "Dept", "path": BASE}]
    for check_mode in (True, False):
        result = run_module(samba_ous, {"ous": ous}, check_mode=check_mode)
        assert result["failed"] is True
        assert "element 1 (Team OU=Dept,DC=example,DC=com) failed" in result["msg"]
        assert "does not exist" in result["msg"]


def test_each_element_reports_what_the_single_module_reports(run_module, directory):
    seed_mixed(directory)
    single_directory = copy.deepcopy(directory)
    expected = [logic.run(item(**element), False, FakeOuIO(single_directory)) for element in MIXED]
    result = run_module(samba_ous, {"ous": MIXED})
    for element, entry, single in zip(MIXED, result["ous"], expected):
        assert entry == {"name": element["name"], "path": element["path"], "changed": single["changed"], "action": single["action"], "ou": single["ou"]}
    assert [{"before": diff["before"], "after": diff["after"]} for diff in result["diff"]] == [
        single["diff"] for single in expected if single["changed"]
    ]
    assert directory.ous == single_directory.ous


def test_what_the_single_module_created_is_unchanged_for_the_batch_and_the_reverse(run_module, directory):
    elements = [{"name": "Dept", "path": BASE, "description": "Department"}, {"name": "Team", "path": f"OU=Dept,{BASE}"}]
    seed(directory, *(item(**element) for element in elements))
    assert run_module(samba_ous, {"ous": elements})["changed"] is False

    directory.ous.clear()
    assert run_module(samba_ous, {"ous": elements})["changed"] is True
    assert [logic.run(item(**element), False, FakeOuIO(directory))["changed"] for element in elements] == [False, False]


def test_failure_at_the_third_of_five_keeps_the_first_two_and_names_them(run_module, directory):
    seed(directory, item("Full"), item("Child", path=f"OU=Full,{BASE}"))
    ous = [
        {"name": "One", "path": BASE}, {"name": "Two", "path": BASE}, {"name": "Full", "path": BASE, "state": "absent"},
        {"name": "Four", "path": BASE}, {"name": "Five", "path": BASE},
    ]
    result = run_module(samba_ous, {"ous": ous})
    assert result["failed"] is True
    assert "element 3 (Full DC=example,DC=com) failed" in result["msg"]
    assert "is not empty" in result["msg"]
    assert "already changed and not taken back: One DC=example,DC=com, Two DC=example,DC=com" in result["msg"]
    assert result["changed"] is True
    assert result["changed_ous"] == [{"name": "One", "path": BASE}, {"name": "Two", "path": BASE}]
    assert [entry["name"] for entry in result["ous"]] == ["One", "Two"]
    # The first two stay; the last two were never touched.
    assert f"ou=one,{BASE}".lower() in directory.ous and f"ou=two,{BASE}".lower() in directory.ous
    assert f"ou=four,{BASE}".lower() not in directory.ous


def test_fifty_unchanged_elements_open_one_connection(run_module, directory):
    ous = [{"name": f"Unit{number}", "path": BASE} for number in range(50)]
    seed(directory, *(item(**element) for element in ous))
    result = run_module(samba_ous, {"ous": ous})
    assert result["changed"] is False
    assert len(result["ous"]) == 50
    assert directory.connections == 1
    assert directory.writes == []


def test_each_element_is_validated_like_the_single_module(run_module, directory):
    missing = run_module(samba_ous, {"ous": [{"name": "NoPath"}]})
    assert missing["failed"] is True and "path" in missing["msg"]
    bad_state = run_module(samba_ous, {"ous": [{"name": "X", "path": BASE, "state": "gone"}]})
    assert bad_state["failed"] is True and "state" in bad_state["msg"]
    assert directory.connections == 0


def test_planned_io_counts_an_ou_the_list_would_create_as_a_parent(monkeypatch):
    existing = {"dc=example,dc=com"}
    monkeypatch.setattr(samba_ldb, "parse_dn", lambda samdb, text: text.lower())
    monkeypatch.setattr(samba_ldb, "build_child_dn", lambda samdb, attr, name, parent: f"{attr}={name},{parent}".lower())
    monkeypatch.setattr(samba_ldb, "dn_exists", lambda samdb, dn: dn in existing)
    planned = samba_ou_io.PlannedOuIO(samdb=None)
    assert planned.parent_exists(BASE) is True
    assert planned.parent_exists(f"OU=Dept,{BASE}") is False
    planned.plan_create("Dept", BASE)
    assert planned.parent_exists(f"ou=dept,{BASE}") is True
    assert planned.parent_exists(f"OU=Other,{BASE}") is False
