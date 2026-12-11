# SPDX-License-Identifier: GPL-2.0-only
"""Fixtures booting Xen under QEMU for the qtb riscv64 tests.

A test takes the `machine` fixture and parametrizes it indirectly with its
pCPU count.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qtb.env import QtbEnv
from qtb.riscv.machine import HostConfig, RiscvTestMachine

def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--log-dir",
        default=None,
        metavar="DIR",
        help="Directory for all logs (QEMU process log, qtest and the "
        "consoles as con<N>.log), one subdirectory per test. When unset, "
        "no logs are written.",
    )

    parser.addoption(
        "--binaries-dir",
        default=None,
        metavar="DIR",
        help="Directory holding the build artifacts (xen, ...) the tests boot.",
    )


@pytest.fixture
def machine(request: pytest.FixtureRequest, qtb_env: QtbEnv):
    """The test's machine: QEMU launched."""
    if not hasattr(request, "param"):
        pytest.fail("machine fixture needs indirect parametrization with the "
                    "pCPU count")
    machine = RiscvTestMachine(
        HostConfig(request.param),
        env=qtb_env,
    )
    with machine:
        machine.launch()
        yield machine


@pytest.fixture
def qtb_env(request: pytest.FixtureRequest) -> QtbEnv:
    log_dir = request.config.getoption("log_dir")
    if log_dir:
        # One <module>/<test> subdirectory per test
        log_dir = Path(log_dir) / request.node.path.stem / request.node.name
        log_dir.mkdir(parents=True, exist_ok=True)

    binaries_dir = request.config.getoption("binaries_dir")
    if binaries_dir is None:
        pytest.fail("no binaries dir: pass --binaries-dir")

    return QtbEnv(
        binaries_dir=Path(binaries_dir),
        log_dir=log_dir,
    )
