"""Prevent private infrastructure names from returning to tracked files."""

from __future__ import annotations

import subprocess
from pathlib import Path

_FORBIDDEN = ("eibmoz", "tebrug", "agrak", "yllej")


def test_tracked_files_use_neutral_infrastructure_names():
    paths = subprocess.run(
        ["git", "ls-files", "-z"], check=True, capture_output=True, text=True
    ).stdout.split("\0")
    forbidden = tuple(word[::-1].casefold() for word in _FORBIDDEN)
    matches = []
    for name in filter(None, paths):
        path = Path(name)
        try:
            contents = path.read_text(encoding="utf-8").casefold()
        except (UnicodeDecodeError, OSError):
            continue
        if any(word in contents for word in forbidden):
            matches.append(name)
    assert matches == [], f"private infrastructure names found in tracked files: {matches}"
