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


# -- snapshots and objectives (SPEC §9.6.2, §9.6.3) ---------------------------------------------


def test_a_snapshot_records_ratings_objectives_and_finding_counts(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    from spokeshave.snapshots import read  # noqa: PLC0415

    repo = git_repo(
        {
            "src/app.py": SIMPLE
            + "\n\nimport pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n",
            "spokeshave.toml": (
                "[objectives]\nmaintainability = 3.5\nunit_size = 4.0\n"
                'security_max_severity = "medium"\n'
            ),
        }
    )

    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    path = capsys.readouterr().out.strip().removeprefix("wrote ")
    data = read(__import__("pathlib").Path(path))

    head = git(repo, "rev-parse", "HEAD").strip()
    assert path.endswith(f".spokeshave/snapshots/{head}.json")
    assert (data["revision"], data["uncommitted_changes"]) == (head, False)
    assert data["objectives"]["maintainability"]["status"] == "met"
    assert data["objectives"]["security_max_severity"] == {
        "target": "medium",
        "value": "high",
        "status": "not met",
    }
    assert data["findings"]["security"]["RAW"]["high"] == 1
    assert data["ratings"]["maintainability"] is not None


def test_objective_trends() -> None:
    from spokeshave.objectives import trend  # noqa: PLC0415

    met = {"target": 3.5, "value": 3.8, "status": "met"}
    better = {"target": 3.5, "value": 4.1, "status": "met"}
    missed = {"target": 3.5, "value": 3.1, "status": "not met"}
    severe = {"target": "high", "value": "critical", "status": "not met"}
    milder = {"target": "high", "value": "high", "status": "met"}

    assert (trend(met, better), trend(better, met), trend(met, met)) == (
        "improved",
        "worsened",
        "unchanged",
    )
    assert (trend(met, missed), trend(missed, met)) == ("worsened", "improved")
    assert trend(severe, milder) == "improved"
