"""Module coupling and component properties in ratings, findings, the change check and the CLI
(SPEC §9.1.4-§9.1.6, §11.3, §13)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import GitRepo, write
from spokeshave.analysis import (
    analyse_sources,
    entanglement_findings,
    independence_findings,
    module_coupling_findings,
)
from spokeshave.change import detect_change, run_check
from spokeshave.cli import main
from spokeshave.config import load_config
from spokeshave.model import load_model
from spokeshave.scope import ScopeRules


def _callers(count: int, target: str = "core.util") -> dict[str, str]:
    """`count` modules in component `api` that each call `util.helper` once."""
    return {
        f"src/api/caller_{index}.py": (
            f"from {target} import helper\n\n\ndef run():\n    return helper()\n"
        )
        for index in range(count)
    }


CORE = {
    "src/core/__init__.py": "",
    "src/core/util.py": "def helper():\n    return 1\n",
    "src/api/__init__.py": "",
}


def _snapshot(files: dict[str, str]):  # type: ignore[no-untyped-def]
    sources = {path: text.encode() for path, text in files.items()}
    return analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model())


def test_module_coupling_rates_the_fan_in_profile() -> None:
    snapshot = _snapshot({**CORE, **_callers(12)})
    ratings = snapshot.ratings()

    coupling = ratings.properties["module_coupling"]
    assert coupling.profile is not None
    assert coupling.profile["moderate"] > 0
    assert coupling.rating is not None
    findings = module_coupling_findings(snapshot)
    assert [(f.location.path, f.measure.value if f.measure else None) for f in findings] == [
        ("src/core/util.py", 12)
    ]
    assert findings[0].risk == "moderate"


def test_component_properties_are_rated_on_the_system() -> None:
    snapshot = _snapshot({**CORE, **_callers(2)})
    ratings = snapshot.ratings()

    independence = ratings.properties["component_independence"]
    assert independence.value is not None
    assert 0 < independence.value < 100
    assert [f.location.path for f in independence_findings(snapshot)] == ["src/core/util.py"]
    assert "component_entanglement" in ratings.properties
    assert ratings.properties["component_entanglement"].value == 0.0


def test_a_cycle_between_components_is_an_entanglement_finding() -> None:
    files = {
        **CORE,
        "src/core/util.py": "from api.caller_0 import run\n\n\ndef helper():\n    return run\n",
        **_callers(3),
    }
    snapshot = _snapshot(files)

    findings = entanglement_findings(snapshot)

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].location.component == "src/core"
    assert "Cyclic dependency from component src/core to src/api" in findings[0].message


def test_code_without_a_resolver_leaves_the_graph_properties_unmeasured() -> None:
    snapshot = _snapshot({"src/app.swift": "func run() -> Int {\n    return 1\n}\n"})
    assert "module_coupling" not in snapshot.ratings().properties
    assert snapshot.graph().partial == {"src/app.swift": "swift"}


def test_a_change_that_raises_fan_in_into_moderate_risk_is_introduced(git_repo: GitRepo) -> None:
    repo = git_repo(
        {**CORE, **_callers(9), "spokeshave.toml": '[project]\nsource_roots = ["src"]\n'}
    )
    write(repo, _callers(12))

    config = load_config(repo, environ={})
    result = run_check(repo, config, load_model(), detect_change(repo, "main", staged=False))

    coupling = [f for f in result.findings if f.rule == "maintainability/module-coupling"]
    assert [
        (f.location.path, f.change, f.measure.base_value if f.measure else None) for f in coupling
    ] == [("src/core/util.py", "introduced", 9)]
    assert "module_coupling" in result.ratings


@pytest.mark.parametrize("output", ["json", "csv", "dot"])
def test_architecture_graph_exports(
    git_repo: GitRepo, output: str, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo(
        {**CORE, **_callers(2), "spokeshave.toml": '[project]\nsource_roots = ["src"]\n'}
    )

    assert main(["-C", str(repo), "architecture", "graph", "--format", output]) == 0

    text = capsys.readouterr().out
    if output == "json":
        edges = json.loads(text)["edges"]
        assert {(edge["source"], edge["target"]) for edge in edges} == {
            ("src/api/caller_0.py", "src/core/util.py"),
            ("src/api/caller_1.py", "src/core/util.py"),
        }
    elif output == "csv":
        assert text.splitlines()[0] == "source,target,type,weight,manual"
        assert "src/api/caller_0.py,src/core/util.py,CODE_CALL,1,false" in text
    else:
        assert '"src/api/caller_0.py" -> "src/core/util.py" [label=1];' in text


def test_architecture_graph_by_component(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo(
        {**CORE, **_callers(2), "spokeshave.toml": '[project]\nsource_roots = ["src"]\n'}
    )
    assert main(["-C", str(repo), "architecture", "graph", "--level", "component"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["lines"] == [{"source": "src/api", "target": "src/core", "weight": 2}]


def test_ratings_text_explains_what_is_not_measured(
    tmp_path: Path, git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"app.py": "def run():\n    return 1\n"})
    assert main(["-C", str(repo), "ratings"]) == 0
    text = capsys.readouterr().out
    assert (
        "component_entanglement   not measured (no dependencies between top-level components)"
        in text
    )


def test_deleting_a_highly_coupled_module_fixes_its_finding(git_repo: GitRepo) -> None:
    repo = git_repo(
        {**CORE, **_callers(12), "spokeshave.toml": '[project]\nsource_roots = ["src"]\n'}
    )
    from conftest import git  # noqa: PLC0415

    git(repo, "rm", "-q", "-r", "src/core", "src/api")
    write(repo, {"src/app.py": "x = 1\n"})

    config = load_config(repo, environ={})
    result = run_check(repo, config, load_model(), detect_change(repo, "main", staged=False))

    fixed = [f for f in result.resolved if f.rule == "maintainability/module-coupling"]
    assert [(f.location.path, f.change) for f in fixed] == [("src/core/util.py", "fixed")]
