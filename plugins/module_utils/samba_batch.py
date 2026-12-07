# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Shared frame of the batch modules (samba_ous, samba_users, ...).

A batch module manages a list of objects of one kind over one connection. Each
element is handed to the ``run`` function of the matching single module, so an
element behaves exactly as it does there; this module only adds what a list
needs: the argument spec around the per-object options, the result that names
every element, and the failure that names the element at fault and what was
already changed. Imports nothing from ``samba``.
"""

from __future__ import annotations

import traceback

from ansible.module_utils.common.text.converters import to_native
from ansible_collections.jomrr.samba.plugins.module_utils.samba_conn import binding_errors, connection_argument_spec


def batch_argument_spec(list_name, item_spec, **constraints):
    """Return the argument spec of a batch module.

    ``item_spec`` is the single module's own per-object spec, so every element
    takes the same options with the same defaults and validation;
    ``constraints`` (for example ``required_if``) apply to each element. The
    connection options stand once beside the list.
    """
    spec = {list_name: {"type": "list", "elements": "dict", "required": True, "options": item_spec, **constraints}}
    spec.update(connection_argument_spec())
    return spec


class Batch:
    """Collect the per-element results of one batch call.

    ``key`` is the plural the result is reported under (``users`` gives
    ``users`` and ``changed_users``). ``identify`` maps an element to the
    fields that identify it, in the order they should be read.
    """

    def __init__(self, module, name, key, identify, domain_errors):
        self.module = module
        self.name = name
        self.key = key
        self.identify = identify
        self.domain_errors = domain_errors
        self._items = []
        self._results = []

    def attempt(self, item, operation):
        """Run ``operation`` for ``item``; a failure ends the call.

        Nothing done so far is taken back: the failure names the element and
        reports the elements already handled and the ones already changed.
        """
        try:
            return operation()
        except self.domain_errors as exc:
            self._fail(item, to_native(exc))
        except binding_errors() as exc:
            self._fail(item, to_native(exc), exception=traceback.format_exc())

    def record(self, item, result):
        """Store ``result`` for ``item``, replacing an earlier one of the same element."""
        for position, known in enumerate(self._items):
            if known is item:
                self._results[position] = result
                return
        self._items.append(item)
        self._results.append(result)

    def run(self, items, run_item):
        """Run ``run_item`` for every element in list order and return the result."""
        for item in items:
            self.record(item, self.attempt(item, lambda item=item: run_item(item)))
        return self.result()

    def result(self):
        """Return the module result: every element, the changed ones, and their diffs."""
        entries = []
        changed = []
        diffs = []
        for item, result in zip(self._items, self._results):
            identity = self.identify(item)
            entry = dict(identity)
            entry.update({field: value for field, value in result.items() if field != "diff"})
            entries.append(entry)
            if result["changed"]:
                changed.append(_identifier(identity))
                diffs.append({**result["diff"], "before_header": _label(identity), "after_header": _label(identity)})
        return {"changed": bool(changed), self.key: entries, f"changed_{self.key}": changed, "diff": diffs}

    def _fail(self, item, cause, **extra):
        done = self.result()
        del done["diff"]
        position = next((index for index, known in enumerate(self._items) if known is item), len(self._items))
        message = f"{self.name}: element {position + 1} ({_label(self.identify(item))}) failed: {cause}"
        changed = done[f"changed_{self.key}"]
        if changed:
            message += "; already changed and not taken back: {}".format(", ".join(_label_of(entry) for entry in changed))
        self.module.fail_json(msg=message, **done, **extra)


def _identifier(identity):
    """Return the identifying value itself when there is one, else the fields."""
    return next(iter(identity.values())) if len(identity) == 1 else dict(identity)


def _label(identity):
    """Return the identifying fields as one readable string."""
    return " ".join(str(value) for value in identity.values())


def _label_of(identifier):
    """Return the readable string of an entry of the changed list."""
    return _label(identifier) if isinstance(identifier, dict) else str(identifier)
