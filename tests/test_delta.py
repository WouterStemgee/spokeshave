"""Delta quality between two revisions (SPEC §9.1.11)."""

from __future__ import annotations

import json

import pytest

from conftest import GitRepo, commit, git, write
from spokeshave.cli import EXIT_OK, main


def _branchy(name: str, branches: int) -> str:
    """A function with `branches` decisions: complex enough to rate badly when large."""
    body = "".join(f"    if x == {index}:\n        y += {index}\n" for index in range(branches))
    return f"def {name}(x):\n    y = 0\n{body}    return y\n"


SIMPLE = "def simple(x):\n    return x + 1\n"


def _repository(git_repo: GitRepo):  # type: ignore[no-untyped-def]
    repo = git_repo(
        {
            "src/kept.py": SIMPLE,
            "src/improved.py": _branchy("tangled", 30),
            "src/gone.py": SIMPLE,
            "tests/test_kept.py": "def test_x():\n    assert True\n",
        }
    )
    git(repo, "tag", "v1")
    write(
        repo,
        {
            "src/kept.py": SIMPLE + "\n\n" + _branchy("grown", 30),
            "src/improved.py": SIMPLE,
            "src/added.py": _branchy("fresh", 12),
            "tests/test_kept.py": "def test_y():\n    assert True\n",
        },
    )
    (repo / "src" / "gone.py").unlink()
    commit(repo, "change")
    return repo


def test_delta_has_four_views_and_per_file_risk_change(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repository(git_repo)

    assert main(["-C", str(repo), "delta", "v1", "--format", "json"]) == EXIT_OK
    result = json.loads(capsys.readouterr().out)

    views = result["views"]
    assert (views["new"]["files"], views["changed"]["files"], views["removed"]["files"]) == (
        1,
        2,
        1,
    )
    assert views["new_and_changed"]["files"] == 3
    assert views["changed"]["before"]["loc"] > 0
    files = {item["path"]: item for item in result["files"]}
    assert set(files) == {
        "src/added.py",
        "src/kept.py",
        "src/improved.py",
        "src/gone.py",
    }  # no tests
    assert files["src/kept.py"]["risk_change"] < 0  # made worse
    assert files["src/improved.py"]["risk_change"] > 0  # the boy-scout rule
    assert files["src/gone.py"]["rating_after"] is None
    assert result["objective"]["status"] in ("met", "not met")


def test_delta_text_lists_the_files_by_risk_change(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repository(git_repo)

    assert main(["-C", str(repo), "delta", "v1", "HEAD"]) == EXIT_OK
    text = capsys.readouterr().out

    assert "New and changed code" in text
    first = text.split("Files by risk change (negative is worse):\n", 1)[1].splitlines()[0]
    assert "src/kept.py" in first  # the file made worst comes first


def test_an_unknown_revision_is_a_usage_error(git_repo: GitRepo) -> None:
    repo = git_repo({"a.py": SIMPLE})

    assert main(["-C", str(repo), "delta", "no-such-tag"]) == 2
