# Copyright: (c) 2026, Jonas Mauer
# GNU General Public License v3.0+ (see LICENSE)
"""Shared fixture for tests that run a module's ``main()`` end to end."""

from __future__ import annotations

import json

import pytest
from ansible.module_utils.testing import patch_module_args

#: The connection options every object module takes.
CONNECTION = {"server": "dc1.example.com", "bind_username": "Administrator", "bind_password": "Bind-S3cret!"}


@pytest.fixture
def run_module(capsys):
    """Return a function that runs ``module.main()`` and returns the JSON it prints.

    Nothing of AnsibleModule is patched, so argument validation and the
    ``no_log`` scrubbing of the result run as they do under Ansible. The list of
    secrets a module hands the controller for redaction is taken out, as the
    controller does; it never reaches a user.
    """
    def run(module, args, check_mode=False):
        with patch_module_args({**CONNECTION, **args, "_ansible_check_mode": check_mode}), pytest.raises(SystemExit):
            module.main()
        result = json.loads(capsys.readouterr().out)
        result.pop("_ansible_new_secrets", None)
        return result

    return run
