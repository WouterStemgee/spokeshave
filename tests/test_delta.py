"""Delta quality between two revisions (SPEC §9.1.11)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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
            + "\n\nimport pickle\n\n\ndef load(blob):\n    return pickle."
            + "loads(blob)\n",
            "spokeshave.toml": (
                "[objectives]\nmaintainability = 3.5\nunit_size = 4.0\n"
                'security_max_severity = "medium"\n'
            ),
        }
    )

    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    path = Path(capsys.readouterr().out.strip().removeprefix("wrote "))
    data = read(path)

    head = git(repo, "rev-parse", "HEAD").strip()
    assert path.parts[-3:] == (".spokeshave", "snapshots", f"{head}.json")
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


# -- reports (SPEC §9.6.3) ----------------------------------------------------------------------


def _snapshot(repo: object, capsys: pytest.CaptureFixture[str]) -> str:
    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    return capsys.readouterr().out.strip().removeprefix("wrote ")


def test_a_report_shows_trends_from_the_snapshots(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"src/app.py": SIMPLE})
    _snapshot(repo, capsys)
    write(repo, {"src/app.py": SIMPLE + "\n\n" + _branchy("grown", 30)})
    commit(repo, "grow")

    assert main(["-C", str(repo), "report", "--format", "markdown"]) == EXIT_OK
    text = capsys.readouterr().out
    assert "**Maintainability trend:**" in text
    assert "2 snapshot(s)" in text

    assert main(["-C", str(repo), "report"]) == EXIT_OK
    page = capsys.readouterr().out
    assert page.startswith("<!DOCTYPE html>")
    assert "<script" not in page
    assert '<svg width="220"' in page


def test_report_values_are_escaped(tmp_path: object, capsys: pytest.CaptureFixture[str]) -> None:

    folder = Path(str(tmp_path))
    hostile = {
        "schema_version": 1,
        "repository": "<script>alert(1)</script>",
        "revision": "a" * 40,
        "ratings": {"maintainability": 4.0},
        "objectives": {},
        "findings": {},
    }
    other = {**hostile, "repository": "other", "revision": "b" * 40}
    (folder / "a.json").write_text(json.dumps(hostile), encoding="utf-8")
    (folder / "b.json").write_text(json.dumps(other), encoding="utf-8")

    assert main(["report", str(folder / "a.json"), str(folder / "b.json")]) == EXIT_OK
    page = capsys.readouterr().out
    assert "<script>alert" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "Library inventory" in page


def test_an_overview_lists_repositories_and_the_libraries_they_share(
    tmp_path: object, capsys: pytest.CaptureFixture[str]
) -> None:

    folder = Path(str(tmp_path))
    base = {"schema_version": 1, "objectives": {}, "activity": {"commits_90_days": 3}}
    shared = [{"purl": "pkg:npm/lodash@4.17.20"}]
    snapshots = [
        {
            **base,
            "repository": "shop",
            "revision": "1" * 40,
            "committed_at": "2026-01-01T00:00:00Z",
            "ratings": {"maintainability": 3.0},
            "findings": {},
            "dependencies": shared,
        },
        {
            **base,
            "repository": "shop",
            "revision": "2" * 40,
            "committed_at": "2026-02-01T00:00:00Z",
            "ratings": {"maintainability": 3.6},
            "findings": {"security": {"RAW": {"critical": 1}}},
            "dependencies": shared,
        },
        {
            **base,
            "repository": "billing",
            "revision": "3" * 40,
            "committed_at": "2026-02-01T00:00:00Z",
            "ratings": {"maintainability": 4.2},
            "findings": {},
            "dependencies": [{"purl": "pkg:npm/lodash@4.17.21"}],
        },
    ]
    paths = []
    for index, data in enumerate(snapshots):
        path = folder / f"{index}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        paths.append(str(path))

    assert main(["report", "--format", "markdown", *paths]) == EXIT_OK
    text = capsys.readouterr().out

    assert "| shop | improving | +0.6 |" in text
    assert "| pkg:npm/lodash | billing 4.17.21, shop 4.17.20 |" in text
    assert "## Systems with critical or high findings" in text
    assert "| shop | 1 |" in text


# -- prioritised findings (SPEC §9.6.4) ---------------------------------------------------------


def _ranked(repo: object, capsys: pytest.CaptureFixture[str]) -> list[str]:
    arguments = ["-C", str(repo), "findings", "--rank", "prioritized", "--format", "json"]
    assert main(arguments) == EXIT_OK
    return [
        f"{item['model']}:{item['location']['path']}"
        for item in json.loads(capsys.readouterr().out)
    ]


UNSAFE = "import pickle\n\n\ndef load(blob):\n    return pickle." + "loads(blob)\n"
FRAGILE = (
    "def read(path):\n    try:\n        return open(path).read()"
    "\n    except:\n        return None\n"
)


def test_prioritised_findings_follow_the_tiers(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo(
        {
            "src/complex.py": _branchy("tangled", 30),
            "src/fragile.py": FRAGILE,
            "src/unsafe.py": UNSAFE,
            "tests/test_unsafe.py": UNSAFE,
        }
    )

    ranked = _ranked(repo, capsys)

    assert ranked.index("security:src/unsafe.py") < ranked.index("reliability:src/fragile.py")
    assert ranked.index("reliability:src/fragile.py") < ranked.index(
        "maintainability:src/complex.py"
    )
    assert ranked[-1] == "security:tests/test_unsafe.py"  # test files come last


def test_met_objectives_lower_a_model_and_changed_files_rise(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    objectives = '[objectives]\nsecurity_max_severity = "{}"\nreliability_max_severity = "none"\n'
    repo = git_repo(
        {
            "src/fragile.py": FRAGILE,
            "src/old.py": UNSAFE,
            "spokeshave.toml": objectives.format("medium"),
        }
    )
    git(repo, "checkout", "-q", "-b", "feature")
    write(
        repo,
        {
            "src/new.py": UNSAFE.replace("def load(", "def load_again("),
            "src/fragile.py": "\n" + FRAGILE,
        },
    )

    unmet = _ranked(repo, capsys)
    write(repo, {"spokeshave.toml": objectives.format("critical")})
    met = _ranked(repo, capsys)

    # Security not met: both security findings first, the changed file on top.
    assert unmet == ["security:src/new.py", "security:src/old.py", "reliability:src/fragile.py"]
    # Security met: it shares a tier with reliability, where changed files come first.
    assert met == ["security:src/new.py", "reliability:src/fragile.py", "security:src/old.py"]


def test_process_signals_in_the_report(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"src/a.py": UNSAFE})
    _snapshot(repo, capsys)
    write(repo, {"src/a.py": SIMPLE, "src/b.py": UNSAFE.replace("def load(", "def load_b(")})
    commit(repo, "move the problem")

    assert main(["-C", str(repo), "report", "--format", "markdown"]) == EXIT_OK
    text = capsys.readouterr().out

    assert "## Finding activity" in text
    # one new, none recurring, none still open, one resolved
    assert "| security | 1 | 0 | 0 | 1 |" in text


def test_time_to_resolve_from_the_ledger() -> None:
    from spokeshave.snapshots import time_to_resolve  # noqa: PLC0415
    from spokeshave.triage import Decision  # noqa: PLC0415

    events = [
        Decision("a", "security/x/y", "WILL_FIX", "me", "2026-01-01T00:00:00+00:00"),
        Decision("a", "security/x/y", "FIXED", "me", "2026-01-11T00:00:00+00:00"),
        Decision("b", "security/x/z", "WILL_FIX", "me", "2026-01-01T00:00:00+00:00"),
        Decision("b", "security/x/z", "FIXED", "me", "2026-01-31T00:00:00+00:00"),
        Decision("c", "reliability/x/w", "ACCEPTED", "me", "2026-01-01T00:00:00+00:00"),
    ]

    assert time_to_resolve(events) == {"security": 20.0}


def _stored(revision: str, committed_at: str, maintainability: float | None) -> dict[str, Any]:
    return {
        "repository": "repo",
        "revision": revision,
        "committed_at": committed_at,
        "ratings": {"maintainability": maintainability},
    }


def test_snapshots_are_ordered_by_instant_across_time_zones() -> None:
    from spokeshave.reports import ordered  # noqa: PLC0415

    later = _stored("b", "2026-06-01T09:30:00+02:00", 3.0)  # 07:30 UTC
    earlier = _stored("a", "2026-06-01T08:00:00+00:00", 3.0)  # 08:00 UTC is later still

    assert [item["revision"] for item in ordered([earlier, later])] == ["b", "a"]


def test_a_missing_latest_rating_is_not_a_decline() -> None:
    from spokeshave.reports import markdown, overview  # noqa: PLC0415

    history = [
        _stored("a", "2026-06-01T08:00:00+00:00", 3.5),
        _stored("b", "2026-06-02T08:00:00+00:00", None),
    ]

    text = markdown(overview({"repo": history}))

    assert "| repo | declining" not in text
    assert "-3.5" not in text


def test_time_to_resolve_shows_without_open_findings() -> None:
    from spokeshave.reports import repository_report  # noqa: PLC0415

    snapshot = {
        **_stored("a", "2026-06-01T08:00:00+00:00", 3.5),
        "time_to_resolve_days": {"security": 4.0},
    }

    titles = [table.title for table in repository_report([snapshot]).tables]

    assert "Time to resolve (median days, from the triage ledger)" in titles


def test_markdown_values_cannot_become_links_or_images() -> None:
    from spokeshave.reports import markdown, repository_report  # noqa: PLC0415

    snapshot = _stored("a", "2026-06-01T08:00:00+00:00", 3.5)
    snapshot["repository"] = "![x](https://host/pixel) www.host.example <img src=x>"

    text = markdown(repository_report([snapshot]))

    assert "](https://" not in text
    assert "<img" not in text
    assert "www.host" not in text


def test_repositories_that_share_a_name_stay_apart() -> None:
    from spokeshave.reports import by_repository  # noqa: PLC0415

    first = {**_stored("a", "2026-06-01T08:00:00+00:00", 3.0), "repository_id": "1" * 40}
    second = {**_stored("b", "2026-06-01T08:00:00+00:00", 4.0), "repository_id": "2" * 40}

    assert sorted(by_repository([first, second])) == ["repo (11111111)", "repo (22222222)"]
    assert list(by_repository([first])) == ["repo"]


def test_a_snapshot_has_open_source_objectives_and_dependencies(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"left-pad": "^1"}},
            "node_modules/left-pad": {"version": "1.3.0", "license": "AGPL-3.0-only"},
        },
    }
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"left-pad": "^1"}}',
            "package-lock.json": json.dumps(lock),
            "app.js": "module.exports = 1;\n",
            "spokeshave.toml": '[objectives]\nopen_source_max_license_risk = "medium"\n',
        }
    )

    assert main(["-C", str(repo), "snapshot"]) == EXIT_OK
    from spokeshave.snapshots import read  # noqa: PLC0415

    data = read(Path(capsys.readouterr().out.strip().removeprefix("wrote ")))

    objectives = data["objectives"]
    assert objectives["open_source_max_severity"]["status"] == "unknown"  # no network
    assert objectives["open_source_max_license_risk"] == {
        "target": "medium",
        "value": "critical",
        "status": "not met",
    }
    assert data["dependencies"] == [
        {"purl": "pkg:npm/left-pad@1.3.0", "direct": True, "manifests": ["package-lock.json"]}
    ]
    assert data["open_findings"]["open-source"]  # the license finding is open
