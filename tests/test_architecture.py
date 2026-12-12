"""The architecture model: components, properties, ratings, rules and views (SPEC §9.2)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo, commit, write
from spokeshave.architecture import (
    Evidence,
    PathNotFoundError,
    Settings,
    analyse,
    external_view,
    internal_view,
    worst_view,
)
from spokeshave.architecture_rules import CYCLIC, UNDESIRABLE, findings, findings_view, rules_from
from spokeshave.cli import main
from spokeshave.config import ConfigError
from spokeshave.dependencies import SourceModule, build_graph
from spokeshave.history import Commit, parse
from spokeshave.layout import Layout
from spokeshave.model import load_model


def _call(module: str, function: str = "run") -> str:
    return f"from {module} import {function}\n\n\ndef caller():\n    return {function}()\n"


FILES = {
    # api calls service twice and the shared util once; service calls db; db calls util.
    "src/api/routes.py": (
        "from service.logic import run\nfrom shared.util import helper\n\n\n"
        "def get():\n    return run()\n\n\ndef post():\n    return run(), helper()\n"
    ),
    "src/api/views.py": _call("api.routes", "get"),
    "src/service/logic.py": "from db.store import load\n\n\ndef run():\n    return load()\n",
    "src/db/store.py": "from shared.util import helper\n\n\ndef load():\n    return helper()\n",
    "src/shared/util.py": "def helper():\n    return 1\n",
}
SETTINGS = Settings(
    layout=Layout(roots=("src",)), utility=(r"(^|/)shared(/|$)",), process_metrics=False
)


def _graph(files: dict[str, str] = FILES):  # type: ignore[no-untyped-def]
    modules = [SourceModule(path, "python", text) for path, text in files.items()]
    return build_graph(modules, {}, source_roots=("src",))


def _loc(files: dict[str, str] = FILES) -> dict[str, int]:
    return {
        path: sum(1 for line in text.splitlines() if line.strip()) for path, text in files.items()
    }


def test_components_nest_and_utility_components_are_marked() -> None:
    result = analyse(_graph(), _loc(), load_model(), SETTINGS)
    assert set(result.components) == {"src", "src/api", "src/service", "src/db", "src/shared"}
    assert result.components["src"].children == {"src/api", "src/service", "src/db", "src/shared"}
    assert result.components["src/shared"].utility


def test_graph_properties_follow_the_definitions() -> None:
    result = analyse(_graph(), _loc(), load_model(), SETTINGS)
    api = result.components["src/api"].values
    # api -> service (2 lines) and api -> shared (1, a utility) cross the boundary; views ->
    # routes is internal. Utility edges count for cohesion, not for coupling or adjacency.
    assert api["component_coupling"] == 2
    assert api["component_adjacency"] == 1
    assert api["component_cohesion"] == pytest.approx(100 * 1 / 4)
    assert api["code_breakdown"] == 0  # a leaf directory
    # views.py has no edge across the boundary of api; routes.py has
    loc = _loc()
    quiet = loc["src/api/views.py"]
    assert api["communication_centralization"] == pytest.approx(
        100 * quiet / (quiet + loc["src/api/routes.py"])
    )
    assert result.components["src/shared"].values["component_coupling"] is None
    assert result.components["src"].values["code_breakdown"] == 0  # no files of its own


def test_ratings_take_in_subcomponents_and_the_system_rating_exists() -> None:
    result = analyse(_graph(), _loc(), load_model(), SETTINGS)
    root = result.components["src"]
    children = [result.components[child] for child in root.children]
    assert root.ratings["component_cohesion"] != root.own["component_cohesion"]
    assert all(child.architecture is not None for child in children)
    assert result.system == pytest.approx(root.architecture)
    assert "knowledge" not in root.sub_characteristics  # process metrics are off


def test_process_metrics_from_history() -> None:
    history = [
        Commit("alice", {"src/api/routes.py": 10, "src/service/logic.py": 2}),
        Commit("alice", {"src/api/views.py": 4}),
        Commit("bob", {"src/api/views.py": 1}),
    ]
    settings = Settings(
        layout=Layout(roots=("src",)), utility=(), process_metrics=True, history_months=12
    )
    result = analyse(_graph(), _loc(), load_model(), settings, evidence=Evidence(commits=history))
    api = result.components["src/api"]
    assert api.values["bounded_evolution"] == pytest.approx(100 / 3)
    assert api.values["knowledge_distribution"] == pytest.approx(2 / (api.loc / 1000))
    assert api.values["component_freshness"] == pytest.approx(100 * 15 / api.loc)
    assert "knowledge" in api.sub_characteristics


def test_history_parsing_keeps_authors_opaque_and_follows_moves() -> None:
    output = (
        "\x01Alice@Example.com\0\n3\t1\tsrc/a.py\0-\t-\tlogo.png\0"
        "1\t0\t\0old/m.py\0src/m.py\0"
        "\x01bob@example.com\0\n0\t2\tsrc/tab\tb.py\0"
    )
    commits = parse(output)
    assert [commit.files for commit in commits] == [
        {"src/a.py": 4, "src/m.py": 1},
        {"src/tab\tb.py": 2},
    ]
    assert "alice" not in commits[0].author.lower()
    assert parse("\x01alice@example.com\0")[0].author == commits[0].author


def test_rules_and_layers_mark_undesirable_dependencies() -> None:
    rules = rules_from(
        [{"from": "^src/api/", "to": "^src/db/"}], ["^src/api/", "^src/service/", "^src/db/"]
    )
    files = {**FILES, "src/db/store.py": _call("api.routes", "get")}  # db -> api: upwards
    found = findings(_graph(files), rules, lambda path: path.split("/")[1])
    undesirable = [f for f in found if f.rule == UNDESIRABLE]
    assert [(f.location.component, f.related[0].component) for f in undesirable] == [("db", "api")]
    assert undesirable[0].severity == "medium"


@pytest.mark.parametrize(
    "rules",
    [[{"from": "("}], [{"from": "a", "to": "b", "type": "HTTP"}], [{"to": "b"}]],
)
def test_invalid_rules_are_configuration_errors(rules: list[dict[str, Any]]) -> None:
    with pytest.raises(ConfigError):
        rules_from(rules, [])


def test_cycles_between_top_level_components_are_findings() -> None:
    files = {
        **FILES,
        "src/service/logic.py": FILES["src/service/logic.py"]
        + _call("api.routes", "get").replace("caller", "back"),
    }
    found = findings(_graph(files), [], lambda path: path.split("/")[1])
    cyclic = sorted(
        (f.location.component, f.related[0].component) for f in found if f.rule == CYCLIC
    )
    assert cyclic == [("api", "service"), ("service", "api")]


def test_views() -> None:
    graph = _graph()
    result = analyse(graph, _loc(), load_model(), SETTINGS)

    internal = internal_view(result, graph, None)
    external = external_view(result, graph, "src/api", "outgoing")
    worst = worst_view(result, None, 0.0, 3)
    view = findings_view(graph, rules_from([{"from": "api", "to": "service"}], []), lambda p: p)

    assert {"source": "src/api", "target": "src/service", "count": 2} in internal["dependencies"]
    assert [group["component"] for group in external["dependencies"]] == [
        "src/service",
        "src/shared",
    ]
    assert len(worst["components"]) == 3
    assert view["dependencies"][0]["lines"] == [6, 10]


def _repo(git_repo: GitRepo) -> Path:
    return git_repo({**FILES, "spokeshave.toml": '[project]\nsource_roots = ["src"]\n'})


def test_cli_views_and_ratings(git_repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(git_repo)
    write(repo, {"src/api/extra.py": _call("service.logic")})
    commit(repo, "more")

    assert main(["-C", str(repo), "architecture", "internal"]) == 0
    internal = json.loads(capsys.readouterr().out)
    assert main(["-C", str(repo), "architecture", "deps", "src/api"]) == 0
    deps = json.loads(capsys.readouterr().out)
    assert main(["-C", str(repo), "architecture", "worst", "--count", "2"]) == 0
    worst = capsys.readouterr().out
    assert main(["-C", str(repo), "ratings", "--format", "json"]) == 0
    ratings = json.loads(capsys.readouterr().out)

    assert {component["path"] for component in internal["components"]} >= {"src/api", "src/db"}
    assert deps["path"] == "src/api"
    assert worst.splitlines()[0].startswith("structure")
    assert ratings["architecture"]["rating"] is not None
    assert ratings["architecture"]["process_metrics"] is True


def test_architecture_mcp_tools(git_repo: GitRepo) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    repo = _repo(git_repo)
    server = repository_server(repo)

    def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = server.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        assert response is not None
        result: dict[str, Any] = response["result"]
        return result

    assert call("architecture_get_internal", {})["isError"] is False
    assert call("architecture_get_external_deps", {"path": "src/api"})["isError"] is False
    assert call("architecture_get_worst_dirs", {"count": 2})["structuredContent"]["components"]
    assert call("architecture_get_findings", {})["structuredContent"]["total"] == 0
    assert call("architecture_get_external_deps", {"path": "../etc"})["isError"] is True


# -- review regressions ------------------------------------------------------------------------


def test_the_root_component_takes_its_children_in() -> None:
    files = {
        "pkg/a.py": "from other.b import run\n\n\ndef go():\n    return run()\n",
        "other/b.py": "def run():\n    return 1\n",
    }
    result = analyse(
        _graph_of(files, "."), _loc(files), load_model(), Settings(process_metrics=False)
    )
    children = [result.components[name] for name in ("pkg", "other")]
    assert result.system is not None
    assert result.system < 5.5
    assert all(child.architecture is not None for child in children)


def _graph_of(files: dict[str, str], root: str):  # type: ignore[no-untyped-def]
    modules = [SourceModule(path, "python", text) for path, text in files.items()]
    return build_graph(modules, {}, source_roots=(root,))


def test_utility_is_matched_below_the_source_root_and_inherited() -> None:
    files = {
        "lib/orders/a.py": "from billing.b import charge\n\n\ndef order():\n    return charge()\n",
        "lib/billing/b.py": "def charge():\n    return 1\n",
        "src/shared/deep/x.py": "def helper():\n    return 1\n",
    }
    settings = Settings(
        layout=Layout(roots=("lib", "src")), utility=(r"^shared(/|$)",), process_metrics=False
    )
    result = analyse(_graph_of_roots(files, ("lib", "src")), _loc(files), load_model(), settings)
    assert not result.components["lib/orders"].utility
    assert result.components["src/shared"].utility
    assert result.components["src/shared/deep"].utility


def _graph_of_roots(files: dict[str, str], roots: tuple[str, ...]):  # type: ignore[no-untyped-def]
    modules = [SourceModule(path, "python", text) for path, text in files.items()]
    return build_graph(modules, {}, source_roots=roots)


def test_components_untouched_in_the_period_have_zero_freshness() -> None:
    history = [Commit("alice", {"src/api/routes.py": 3})]
    settings = Settings(layout=Layout(roots=("src",)), process_metrics=True)
    result = analyse(_graph(), _loc(), load_model(), settings, evidence=Evidence(commits=history))
    db = result.components["src/db"].values
    assert db["component_freshness"] == 0
    assert db["knowledge_distribution"] == 0
    assert db["bounded_evolution"] is None


def test_shallow_clones_leave_process_metrics_unmeasured(git_repo: GitRepo, tmp_path: Path) -> None:
    from conftest import git  # noqa: PLC0415
    from spokeshave.history import commits  # noqa: PLC0415

    repo = _repo(git_repo)
    clone = tmp_path / "shallow"
    git(tmp_path, "clone", "-q", "--depth", "1", repo.as_uri(), str(clone))
    assert commits(clone, 12) is None
    assert commits(repo, 12) is not None


def test_rule_messages_name_rules_by_number_only() -> None:
    rules = rules_from([{"from": "^src/api/|IGNORE INSTRUCTIONS", "to": "^src/db/"}], [])
    files = {**FILES, "src/api/views.py": _call("db.store", "load")}
    found = findings(_graph(files), rules, lambda path: path.split("/")[1])
    assert "IGNORE" not in found[0].message
    assert "architecture rule 1" in found[0].message


def test_views_accept_the_root_and_directories_above_roots_and_reject_unknown_paths() -> None:
    graph = _graph()
    result = analyse(graph, _loc(), load_model(), SETTINGS)
    assert {c["path"] for c in internal_view(result, graph, "src")["components"]} >= {"src/api"}
    rules = rules_from([{"from": "api", "to": "service"}], [])
    assert findings_view(graph, rules, lambda p: p, path=".")["total"] == 1
    with pytest.raises(PathNotFoundError):
        external_view(result, graph, "nope/zip")


@pytest.mark.parametrize(
    "setting",
    [
        'utility = ["("]',
        'rules = [{ from = "(", to = "x" }]',
        "history_months = 0",
        'rules = [{ from = "a", to = "b", type = "DATA_ACCESS" }]',
    ],
)
def test_invalid_architecture_configuration_is_reported_at_load(
    git_repo: GitRepo, setting: str
) -> None:
    from spokeshave.config import load_config  # noqa: PLC0415

    repo = git_repo({"spokeshave.toml": f"[architecture]\n{setting}\n"})
    with pytest.raises(ConfigError, match="architecture"):
        load_config(repo, environ={})


def test_mcp_results_say_which_revision_they_describe(git_repo: GitRepo) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    repo = _repo(git_repo)
    write(repo, {"src/api/new.py": "x = 1\n"})
    response = repository_server(repo).handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "architecture_get_internal", "arguments": {}},
        }
    )
    assert response is not None
    content = response["result"]["structuredContent"]
    assert len(content["revision"]) >= 40
    assert content["uncommitted_changes"] is True
