"""Prevent private infrastructure names from returning to tracked files."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

_FORBIDDEN = ("eibmoz", "tebrug", "agrak", "yllej")
_REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _name_pattern(names: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile(
        r"(?<![A-Za-z0-9])(?:" + "|".join(map(re.escape, names)) + r")(?![A-Za-z0-9])",
        re.IGNORECASE,
    )


def test_tracked_files_use_neutral_infrastructure_names():
    paths = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=_REPOSITORY_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split("\0")
    pattern = _name_pattern(tuple(word[::-1] for word in _FORBIDDEN))
    matches = []
    for name in filter(None, paths):
        try:
            contents = (_REPOSITORY_ROOT / name).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if pattern.search(contents):
            matches.append(name)
    assert matches == [], f"private infrastructure names found in tracked files: {matches}"


def test_name_pattern_matches_only_whole_words():
    name = "example"
    pattern = _name_pattern((name,))
    assert pattern.search(f"server-a.{name}.internal")
    assert pattern.search(name)
    assert not pattern.search(f"prefix{name}suffix")


def test_name_pattern_treats_underscore_hyphen_and_dot_as_boundaries():
    name = "NAME"
    pattern = _name_pattern((name,))
    for candidate in (f"{name}_host", f"host_{name}", f"{name}-1", f"{name}.example"):
        assert pattern.search(candidate), candidate
    assert not pattern.search(f"prefix{name}suffix")
