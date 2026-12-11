"""Tests for gitignore-style glob matching."""

from __future__ import annotations

import pytest

from spokeshave.globs import matches_any


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("test_*.py", "test_app.py", True),
        ("test_*.py", "pkg/sub/test_app.py", True),
        ("test_*.py", "pkg/app_test.py", False),
        ("vendor/", "vendor/lib/x.js", True),
        ("vendor/", "src/vendor/x.js", True),
        ("vendor/", "src/vendors/x.js", False),
        ("**/src/test/**", "app/src/test/java/A.java", True),
        ("**/src/test/**", "src/test/A.java", True),
        ("**/src/test/**", "src/main/A.java", False),
        ("*.min.js", "static/app.min.js", True),
        ("docs/*.md", "docs/a.md", True),
        ("docs/*.md", "docs/sub/a.md", False),
        ("docs/**/*.md", "docs/sub/a.md", True),
        ("file?.txt", "file1.txt", True),
        ("[!a]*.txt", "b.txt", True),
        ("[!a]*.txt", "a.txt", False),
    ],
)
def test_matches(pattern: str, path: str, expected: bool) -> None:
    assert matches_any(path, [pattern]) is expected


def test_no_patterns_never_match() -> None:
    assert not matches_any("anything.py", [])
