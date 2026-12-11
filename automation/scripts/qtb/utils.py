# SPDX-License-Identifier: GPL-2.0-only
"""Generic helpers shared by the QTB test frameworks."""

from __future__ import annotations

from pathlib import Path


def resolve_under(file_name: str, base: Path) -> Path:
    """Resolve `file_name` against `base`, absolute paths pass through."""
    p = Path(file_name)
    path = p if p.is_absolute() else base / p
    if not path.exists():
        raise FileNotFoundError(
            f"cannot resolve {str(path)!r}: does not exist"
        )
    return path
