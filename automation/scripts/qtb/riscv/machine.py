# SPDX-License-Identifier: GPL-2.0-only
"""QtbMachine for riscv64."""

from __future__ import annotations

import shutil
from collections.abc import Sequence
from dataclasses import dataclass

import pexpect
from qemu.qtb import GuestConsoleSession
from qemu.qtb import QtbMachine

from qtb.env import QtbEnv
from qtb.utils import resolve_under


@dataclass(frozen=True)
class HostConfig:
    """The test-agnostic description of what to boot."""

    pcpu: int
    memory: int = 2048  # MB


class RiscvTestMachine(QtbMachine):
    arch_name = "riscv64"
    gdb_arch = "riscv:rv64"

    qemu_bin = "qemu-system-riscv64"

    def __init__(
        self,
        host_config: HostConfig,
        *,
        env: QtbEnv,
    ) -> None:
        self.host = host_config
        self.env = env
        # Resolved before QEMU starts, so a missing binary fails early.
        self.xen = resolve_under("xen", env.binaries_dir)
        super().__init__(
            memory=self.host.memory,
            cpus=self.host.pcpu,
            mirror_console=True,
            # Default expect timeout
            timeout=30,
            log_dir=str(env.log_dir) if env.log_dir else None,
        )

    # Implements QtbMachine._machine_args()
    def _machine_args(self, memory: int, cpus: int) -> Sequence[str]:
        machine_opt = "virt,aia=aplic-imsic"
        cpu_opt = "rv64,svpbmt=on"
        return [
            "-M",
            machine_opt,
            "-cpu",
            cpu_opt,
            "-smp",
            str(cpus),
            "-m",
            str(memory),
            "-kernel",
            str(self.xen),
        ]

    # Implements QtbMachine._resolve_binary()
    @classmethod
    def _resolve_binary(cls) -> str:
        qemu = shutil.which(cls.qemu_bin)
        if qemu is None:
            raise FileNotFoundError(f"{cls.qemu_bin} not found in PATH")
        return qemu

    def get_host_console(self) -> GuestConsoleSession | None:
        return self.console

    @staticmethod
    def expect_console(
        console: GuestConsoleSession | None, expected: str, timeout: int
    ) -> None:
        """Wait for `expected` on console and fail if it does not show up
        within `timeout`, which overrides the default one from QtbMachine."""
        if console is None:
            raise RuntimeError("Xen console not wired up, host not launched?")
        try:
            console.expect_exact(expected, timeout=timeout)
        except pexpect.TIMEOUT:
            raise AssertionError(
                f"{expected!r} not seen within {timeout}s"
            ) from None
        except pexpect.EOF:
            raise AssertionError(
                f"console closed before {expected!r}"
            ) from None
