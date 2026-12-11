# SPDX-License-Identifier: GPL-2.0-only
"""Run environment shared by every test."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class QtbEnv:
    """Directories the tests boot from and log to, from the pytest options."""

    binaries_dir: Path  # Build artifacts (xen, ...) the hosts boot.
    log_dir: Path | None = None  # Logs, kept after the run.
