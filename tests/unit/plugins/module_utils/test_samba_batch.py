# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Unit tests for the shared frame of the batch modules."""

from __future__ import annotations

import pytest
from ansible_collections.jomrr.samba.plugins.module_utils import samba_batch


class DomainError(Exception):
    """Stand-in for a logic layer's user-facing error."""


class FailJson(Exception):
    """Raised by the fake fail_json to capture what the module would report."""


class FakeModule:
    def fail_json(self, **kwargs):
        raise FailJson(kwargs)


def make_batch(identify=lambda item: {"name": item["name"]}):
    return samba_batch.Batch(FakeModule(), "samba_things", "things", identify, (DomainError,))


def run_item(item):
    if item.get("fail"):
        raise DomainError(f"cannot handle '{item['name']}'")
    changed = item.get("changed", False)
    return {
        "changed": changed,
        "action": "modified" if changed else "unchanged",
        "diff": {"before": {"v": 1}, "after": {"v": 2 if changed else 1}},
        "thing": {"name": item["name"]},
    }


def test_argument_spec_wraps_the_item_options_beside_the_connection():
    item_spec = {"name": {"type": "str", "required": True}}
    spec = samba_batch.batch_argument_spec("things", item_spec, required_if=[("a", "b", ["c"])])
    assert spec["things"] == {
        "type": "list", "elements": "dict", "required": True, "options": item_spec, "required_if": [("a", "b", ["c"])],
    }
    assert spec["bind_password"]["no_log"] is True
    assert {"server", "bind_username", "realm"} <= set(spec)


def test_result_names_every_element_in_list_order_and_the_changed_ones():
    items = [{"name": "a", "changed": True}, {"name": "b"}, {"name": "c", "changed": True}]
    result = make_batch().run(items, run_item)
    assert result["changed"] is True
    assert [entry["name"] for entry in result["things"]] == ["a", "b", "c"]
    assert result["things"][1] == {"name": "b", "changed": False, "action": "unchanged", "thing": {"name": "b"}}
    assert result["changed_things"] == ["a", "c"]
    # One diff per changed element, headed by its identifier; none for the rest.
    assert result["diff"] == [
        {"before": {"v": 1}, "after": {"v": 2}, "before_header": "a", "after_header": "a"},
        {"before": {"v": 1}, "after": {"v": 2}, "before_header": "c", "after_header": "c"},
    ]


def test_nothing_changed_reports_unchanged():
    result = make_batch().run([{"name": "a"}, {"name": "b"}], run_item)
    assert result["changed"] is False
    assert result["changed_things"] == []
    assert result["diff"] == []


def test_several_identifying_fields_are_reported_as_a_dict():
    batch = make_batch(lambda item: {"zone": item["zone"], "name": item["name"]})
    result = batch.run([{"zone": "example.com", "name": "www", "changed": True}], run_item)
    assert result["changed_things"] == [{"zone": "example.com", "name": "www"}]
    assert result["diff"][0]["before_header"] == "example.com www"


def test_failure_at_the_third_of_five_keeps_and_reports_the_first_two():
    items = [
        {"name": "a", "changed": True}, {"name": "b", "changed": True}, {"name": "c", "fail": True},
        {"name": "d", "changed": True}, {"name": "e"},
    ]
    handled = []

    def tracking(item):
        handled.append(item["name"])
        return run_item(item)

    with pytest.raises(FailJson) as raised:
        make_batch().run(items, tracking)
    failure = raised.value.args[0]
    # The call stops at the failing element; the later ones are never touched.
    assert handled == ["a", "b", "c"]
    assert "element 3 (c) failed: cannot handle 'c'" in failure["msg"]
    assert "already changed and not taken back: a, b" in failure["msg"]
    assert failure["changed"] is True
    assert failure["changed_things"] == ["a", "b"]
    assert [entry["name"] for entry in failure["things"]] == ["a", "b"]


def test_failure_of_the_first_element_reports_nothing_changed():
    with pytest.raises(FailJson) as raised:
        make_batch().run([{"name": "a", "fail": True}], run_item)
    failure = raised.value.args[0]
    assert failure["msg"] == "samba_things: element 1 (a) failed: cannot handle 'a'"
    assert failure["changed"] is False
    assert failure["things"] == []


def test_recording_an_element_again_replaces_its_result():
    batch = make_batch()
    first, second = {"name": "a"}, {"name": "b"}
    batch.record(first, run_item(first))
    batch.record(second, run_item(second))
    batch.record(first, run_item({"name": "a", "changed": True}))
    result = batch.result()
    assert [entry["name"] for entry in result["things"]] == ["a", "b"]
    assert result["changed_things"] == ["a"]
