# SPDX-License-Identifier: GPL-2.0-only
"""Console string expectation tests (console-test).

Boot Xen under QEMU and check its console, within the timeout.
"""

from __future__ import annotations

import os

import pytest
from qemu.qtb import GuestConsoleSession

from qtb.riscv.machine import RiscvTestMachine

# Per expected string (seconds)
TIMEOUT: int = int(
    os.environ.get("TEST_TIMEOUT_OVERRIDE") or os.environ.get("TEST_TIMEOUT")
    or 1500
)


def _check_console(console: GuestConsoleSession, expect: list[str]) -> None:
    """Assert each string in `expect` is printed on console, in order."""
    for s in expect:
        RiscvTestMachine.expect_console(console, s, TIMEOUT)


def _check_host_boot(machine: RiscvTestMachine) -> None:
    _check_console(machine.get_host_console(), ["All set up"])


@pytest.mark.parametrize("machine", [pytest.param(1, id="1pcpu")], indirect=True)
def test_host_boot(machine):
    _check_host_boot(machine)
