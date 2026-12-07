# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Unit tests for the samba_users batch module.

``main()`` runs end to end against a faked directory, so these need no samba
bindings. Importing the module must also not require samba."""

from __future__ import annotations

import copy
import json

import pytest
from ansible_collections.jomrr.samba.plugins.module_utils import samba_user_logic as logic
from ansible_collections.jomrr.samba.plugins.modules import samba_users

USERS_DN = "CN=Users,DC=example,DC=com"
PASSWORDS = ("Jdoe-S3cret-1!", "Asmith-S3cret-2!", "Rotated-S3cret-3!")


class Directory:
    """The users of a faked directory, plus every write and connection made."""

    def __init__(self):
        self.users = {}
        self.writes = []
        self.connections = 0
        #: Users whose creation the directory refuses (to test a failing element).
        self.refused = set()


class FakeUserIO:
    """Stateful stand-in for SambaUserIO."""

    def __init__(self, directory):
        self.directory = directory

    def _by_dn(self, dn):
        return next(user for user in self.directory.users.values() if user["_dn"] == dn)

    def read_current(self, username):
        user = self.directory.users.get(username.lower())
        return None if user is None else dict(user)

    def rfc2307_provisioned(self):
        return True

    def create_user(self, username, password, path, attrs):
        if username in self.directory.refused:
            raise logic.SambaUserError(f"user '{username}' already exists (created concurrently?)")
        self.directory.writes.append(("create_user", username, password))
        user = {
            "given_name": None, "surname": None, "display_name": None, "email": None, "description": None,
            "enabled": True, "_dn": f"CN={username},{path or USERS_DN}", "_uac": 512,
        }
        user.update(attrs)
        user["display_name"] = " ".join(part for part in (attrs.get("given_name"), attrs.get("surname")) if part) or None
        self.directory.users[username.lower()] = user

    def apply_attrs(self, dn, attr_changes):
        self.directory.writes.append(("apply_attrs", dn))
        self._by_dn(dn).update(attr_changes)

    def set_enabled(self, dn, current_uac, enabled):
        self.directory.writes.append(("set_enabled", dn, enabled))
        self._by_dn(dn)["enabled"] = enabled

    def set_password(self, dn, password):
        self.directory.writes.append(("set_password", dn, password))

    def delete(self, dn):
        self.directory.writes.append(("delete", dn))
        user = self._by_dn(dn)
        self.directory.users = {name: other for name, other in self.directory.users.items() if other is not user}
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

    monkeypatch.setattr(samba_users, "connect_samdb", connect)
    monkeypatch.setattr(samba_users, "SambaUserIO", lambda samdb: FakeUserIO(directory))
    return directory


def seed(directory, *elements):
    """Create users through the single module's logic."""
    for element in elements:
        logic.run(item(**element), False, FakeUserIO(directory))
    directory.writes.clear()


#: create, modify, remove and unchanged in one list.
MIXED = [
    {"username": "jdoe", "given_name": "Jane", "surname": "Doe", "password": PASSWORDS[0]},
    {"username": "asmith", "description": "Engineering", "password": PASSWORDS[1]},
    {"username": "former", "state": "absent"},
    {"username": "same", "given_name": "Sam", "password": PASSWORDS[1]},
]


def seed_mixed(directory):
    seed(
        directory,
        {"username": "asmith", "password": PASSWORDS[1]},
        {"username": "former", "password": PASSWORDS[1]},
        {"username": "same", "given_name": "Sam", "password": PASSWORDS[1]},
    )


def summary(result):
    return [(entry["username"], entry["action"], entry["changed"]) for entry in result["users"]]


def test_module_imports_without_samba():
    assert hasattr(samba_users, "main")


def test_mixed_list_creates_modifies_removes_and_leaves_unchanged(run_module, directory):
    seed_mixed(directory)
    result = run_module(samba_users, {"users": MIXED})
    assert result["changed"] is True
    assert summary(result) == [
        ("jdoe", "created", True), ("asmith", "modified", True), ("former", "deleted", True), ("same", "unchanged", False),
    ]
    # The changed users by name, for a caller that shows the result without no_log.
    assert result["changed_users"] == ["jdoe", "asmith", "former"]
    assert sorted(directory.users) == ["asmith", "jdoe", "same"]
    assert directory.users["jdoe"]["display_name"] == "Jane Doe"
    again = run_module(samba_users, {"users": MIXED})
    assert again["changed"] is False
    assert again["changed_users"] == []


def test_check_mode_predicts_the_real_run_and_writes_nothing(run_module, directory):
    seed_mixed(directory)
    before = copy.deepcopy(directory.users)
    predicted = run_module(samba_users, {"users": MIXED}, check_mode=True)
    assert directory.writes == []
    assert directory.users == before
    real = run_module(samba_users, {"users": MIXED})
    assert summary(predicted) == summary(real)
    assert predicted["changed_users"] == real["changed_users"]
    assert predicted["diff"] == real["diff"]


def test_each_element_reports_what_the_single_module_reports(run_module, directory):
    seed_mixed(directory)
    single_directory = copy.deepcopy(directory)
    expected = [logic.run(item(**element), False, FakeUserIO(single_directory)) for element in MIXED]
    result = run_module(samba_users, {"users": MIXED})
    for element, entry, single in zip(MIXED, result["users"], expected):
        assert entry == {"username": element["username"], "changed": single["changed"], "action": single["action"], "user": single["user"]}
    assert [{"before": diff["before"], "after": diff["after"]} for diff in result["diff"]] == [
        single["diff"] for single in expected if single["changed"]
    ]
    assert [diff["before_header"] for diff in result["diff"]] == ["jdoe", "asmith", "former"]
    assert directory.users == single_directory.users


def test_what_the_single_module_created_is_unchanged_for_the_batch_and_the_reverse(run_module, directory):
    elements = [MIXED[0], MIXED[3]]
    seed(directory, *elements)
    assert run_module(samba_users, {"users": elements})["changed"] is False

    directory.users.clear()
    assert run_module(samba_users, {"users": elements})["changed"] is True
    assert [logic.run(item(**element), False, FakeUserIO(directory))["changed"] for element in elements] == [False, False]


def test_update_password_applies_per_element(run_module, directory):
    seed(directory, {"username": "jdoe", "password": PASSWORDS[0]}, {"username": "asmith", "password": PASSWORDS[1]})
    users = [
        {"username": "jdoe", "password": PASSWORDS[2], "update_password": "always"},
        {"username": "asmith", "password": PASSWORDS[2]},
    ]
    result = run_module(samba_users, {"users": users})
    assert result["changed_users"] == ["jdoe"]
    assert directory.writes == [("set_password", f"CN=jdoe,{USERS_DN}", PASSWORDS[2])]


def test_no_password_in_result_diff_or_error(run_module, directory):
    seed_mixed(directory)
    # Check mode first (it writes nothing), then the real run: same changes.
    for check_mode in (True, False):
        result = run_module(samba_users, {"users": MIXED}, check_mode=check_mode)
        assert result["changed_users"] == ["jdoe", "asmith", "former"]
        for password in PASSWORDS:
            assert password not in json.dumps(result)

    # A failing element: neither the message nor the reported elements leak one.
    directory.refused.add("newcomer")
    failed = run_module(samba_users, {"users": [
        {"username": "asmith", "password": PASSWORDS[2], "update_password": "always"},
        {"username": "newcomer", "password": PASSWORDS[0]},
    ]})
    assert failed["failed"] is True
    assert "element 2 (newcomer) failed" in failed["msg"]
    assert failed["changed_users"] == ["asmith"]
    # An element that fails validation: Ansible's own message is scrubbed too.
    invalid = run_module(samba_users, {"users": [{"username": "jdoe", "password": PASSWORDS[0], "state": "gone"}]})
    assert invalid["failed"] is True
    for password in PASSWORDS:
        assert password not in json.dumps(failed)
        assert password not in json.dumps(invalid)


def test_creating_a_user_without_a_password_fails_and_names_the_element(run_module, directory):
    result = run_module(samba_users, {"users": [{"username": "jdoe", "password": PASSWORDS[0]}, {"username": "nopass"}]})
    assert result["failed"] is True
    assert "element 2 (nopass) failed: password is required to create user 'nopass'" in result["msg"]
    assert result["changed_users"] == ["jdoe"]


def test_failure_at_the_third_of_five_keeps_the_first_two_and_names_them(run_module, directory):
    directory.refused.add("three")
    users = [{"username": name, "password": PASSWORDS[0]} for name in ("one", "two", "three", "four", "five")]
    result = run_module(samba_users, {"users": users})
    assert result["failed"] is True
    assert "element 3 (three) failed" in result["msg"]
    assert "already changed and not taken back: one, two" in result["msg"]
    assert result["changed"] is True
    assert result["changed_users"] == ["one", "two"]
    assert summary(result) == [("one", "created", True), ("two", "created", True)]
    assert sorted(directory.users) == ["one", "two"]


def test_fifty_unchanged_elements_open_one_connection(run_module, directory):
    users = [{"username": f"user{number}", "password": PASSWORDS[0]} for number in range(50)]
    seed(directory, *users)
    result = run_module(samba_users, {"users": users})
    assert result["changed"] is False
    assert len(result["users"]) == 50
    assert directory.connections == 1
    assert directory.writes == []


def test_each_element_is_validated_like_the_single_module(run_module, directory):
    # The single module's alias and defaults apply to each element.
    seed(directory, {"username": "jdoe", "password": PASSWORDS[0]})
    aliased = run_module(samba_users, {"users": [{"name": "jdoe"}]})
    assert summary(aliased) == [("jdoe", "unchanged", False)]
    missing = run_module(samba_users, {"users": [{"given_name": "Nobody"}]})
    assert missing["failed"] is True and "username" in missing["msg"]
    bad_choice = run_module(samba_users, {"users": [{"username": "jdoe", "update_password": "sometimes"}]})
    assert bad_choice["failed"] is True and "update_password" in bad_choice["msg"]
