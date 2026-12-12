"""Defined components, groups and flattened directories (SPEC §4, §9.2.2)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from conftest import GitRepo
from spokeshave.analysis import analyse_sources
from spokeshave.architecture import (
    PathNotFoundError,
    Settings,
    analyse,
    external_view,
    internal_view,
    modules_under,
    worst_view,
)
from spokeshave.cli import main
from spokeshave.config import ConfigError, load_config
from spokeshave.dependencies import SourceModule, build_graph
from spokeshave.globs import names_any
from spokeshave.layout import DEFINED, DIRECTORY, GROUP, Defined, Layout, layout_of, tree
from spokeshave.model import load_model
from spokeshave.scope import ScopeRules


def _call(module: str, function: str = "run") -> str:
    return f"from {module} import {function}\n\n\ndef caller():\n    return {function}()\n"


# api calls service on two lines and the shared helper on one; service calls db on one line; db
# calls the shared helper on one line. The same system as test_architecture.py.
FILES = {
    "src/api/routes.py": (
        "from service.logic import run\nfrom shared.util import helper\n\n\n"
        "def get():\n    return run()\n\n\ndef post():\n    return run(), helper()\n"
    ),
    "src/api/views.py": _call("api.routes", "get"),
    "src/service/logic.py": "from db.store import load\n\n\ndef run():\n    return load()\n",
    "src/db/store.py": "from shared.util import helper\n\n\ndef load():\n    return helper()\n",
    "src/shared/util.py": "def helper():\n    return 1\n",
}
UTILITY = (r"(^|/)shared(/|$)",)
DEFINED_COMPONENTS = (
    Defined("web", ("src/api/",)),
    Defined("backend", ("src/service/", "src/db/")),
    Defined("shared", ("src/shared/",)),
)


def _graph(files: dict[str, str] = FILES, roots: tuple[str, ...] = ("src",)):  # type: ignore[no-untyped-def]
    modules = [SourceModule(path, "python", text) for path, text in files.items()]
    return build_graph(modules, {}, source_roots=roots)


def _loc(files: dict[str, str] = FILES) -> dict[str, int]:
    return {
        path: sum(1 for line in text.splitlines() if line.strip()) for path, text in files.items()
    }


def _analyse(layout: Layout, files: dict[str, str] = FILES):  # type: ignore[no-untyped-def]
    settings = Settings(layout=layout, utility=UTILITY, process_metrics=False)
    graph = _graph(files, layout.roots)
    return graph, analyse(graph, _loc(files), load_model(), settings)


# -- the layout --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("layout", "path", "expected"),
    [
        (Layout(), "a/b/c.py", "a"),
        (Layout(depth=2), "a/b/c.py", "a/b"),
        (Layout(depth=2), "a/c.py", "a"),
        (Layout(), "c.py", "(root)"),
        (Layout(depth=0), "a/b/c.py", "(root)"),
        (Layout(roots=("src",)), "src/c.py", "src"),
        (Layout(roots=("src",)), "src/a/b/c.py", "src/a"),
        (Layout(roots=("src",)), "docs/a/c.py", "docs"),
        (Layout(roots=("src",), depth=0), "src/a/c.py", "src"),
    ],
)
def test_without_settings_top_level_components_are_directories(
    layout: Layout, path: str, expected: str
) -> None:
    assert layout.top_level(path) == expected


def test_flattened_directories_are_skipped_and_the_depth_counts_the_others() -> None:
    layout = Layout(flatten=("src", "src/main", "src/main/java"), depth=2)
    path = "src/main/java/orders/model/Order.java"
    assert layout.directories(path) == [
        ".",
        "src/main/java/orders",
        "src/main/java/orders/model",
    ]
    assert layout.top_level(path) == "src/main/java/orders/model"
    assert layout.top_level("src/main/java/App.java") == "(root)"  # files move to the parent


def test_a_flatten_pattern_names_a_directory_not_what_is_below_it() -> None:
    assert names_any("src/main", ["src/main"])
    assert not names_any("src/main/java", ["src/main"])
    assert names_any("a/b/main", ["main"])  # a name without a slash, at any depth
    assert names_any("x/y/main", ["**/main"])
    assert not names_any("x/main/y", ["**/main"])


def test_the_source_root_is_never_flattened() -> None:
    layout = Layout(roots=("src",), flatten=("src", "src/app"))
    assert layout.directories("src/app/orders/x.py") == ["src", "src/app/orders"]
    assert layout.top_level("src/app/orders/x.py") == "src/app/orders"


def test_defined_components_take_files_in_order_and_the_rest_is_the_remainder() -> None:
    layout = Layout(
        components=(
            Defined("api", ("src/api/",), ("**/generated/",)),
            Defined("everything", ("*.py",)),
        )
    )
    assert layout.top_level("src/api/routes.py") == "api"
    assert layout.top_level("src/api/generated/stubs.py") == "everything"  # excluded from api
    assert layout.top_level("docs/notes.txt") == "(other)"
    assert layout.base_chain("src/api/routes.py") == [".", "api"]


def test_groups_sit_between_the_root_and_their_components() -> None:
    layout = Layout(roots=("src",), groups=(Defined("backend", ("service/", "db/")),))
    placed = tree(layout, FILES)
    assert placed.chains["src/db/store.py"] == ["src", "backend", "src/db"]
    assert placed.chains["src/api/routes.py"] == ["src", "src/api"]
    assert placed.kind_of("backend") == GROUP
    assert placed.kind_of("src/db") == DIRECTORY
    assert layout.top_level("src/db/store.py") == "src/db"  # maintainability: no groups


def test_a_group_without_members_is_not_in_the_tree() -> None:
    layout = Layout(roots=("src",), groups=(Defined("src/api", ("nothing/",)),))
    placed = tree(layout, FILES)
    assert placed.kind_of("src/api") == DIRECTORY
    assert not placed.groups


@pytest.mark.parametrize(
    ("layout", "message"),
    [
        (Layout(roots=("src",), groups=(Defined("src/db", ("db/",)),)), "also the name"),
        (Layout(roots=("src",), groups=(Defined("src/api", ("db/",)),)), "also the name"),
        (
            Layout(roots=("lib", "src"), groups=(Defined("all", ("*",)),)),
            "two roots",
        ),
    ],
)
def test_a_group_must_be_one_component_of_one_root(layout: Layout, message: str) -> None:
    files = {**FILES, "lib/extra/x.py": "y = 1\n"}
    with pytest.raises(ConfigError, match=message):
        tree(layout, files)


# -- the architecture model --------------------------------------------------------------------


def test_defined_components_replace_the_directories() -> None:
    _, result = _analyse(Layout(roots=("src",), components=DEFINED_COMPONENTS))
    assert result.roots == (".",)
    assert set(result.components) == {".", "web", "backend", "shared"}
    assert result.components["."].children == {"web", "backend", "shared"}
    assert result.components["backend"].files == ["src/db/store.py", "src/service/logic.py"]
    assert result.components["backend"].kind == DEFINED
    assert result.components["shared"].utility  # its name matches the utility pattern
    backend = result.components["backend"].values
    # service -> db is internal (1); api -> service (2) comes in; db -> shared (1) goes to a
    # utility: it counts for cohesion and centralization only.
    assert backend["component_coupling"] == 2
    assert backend["component_adjacency"] == 1
    assert backend["component_cohesion"] == pytest.approx(100 * 1 / 4)
    assert backend["communication_centralization"] == 0
    assert backend["code_breakdown"] == 0  # a defined component has no subcomponents
    assert result.system == pytest.approx(result.components["."].architecture)


def test_groups_nest_and_are_rated() -> None:
    _, result = _analyse(Layout(roots=("src",), groups=(Defined("backend", ("service/", "db/")),)))
    root, backend = result.components["src"], result.components["backend"]
    assert root.children == {"src/api", "backend", "src/shared"}
    assert backend.children == {"src/service", "src/db"}
    assert (backend.kind, backend.level, result.components["src/db"].level) == (GROUP, 1, 2)
    assert backend.values["component_coupling"] == 2
    assert backend.values["component_cohesion"] == pytest.approx(25.0)
    assert backend.architecture is not None
    # Seen from api, the far end of its dependency on service is now the group.
    assert result.components["src/api"].values["component_adjacency"] == 1
    assert result.components["src/service"].values["component_adjacency"] == 2
    assert not backend.utility


def test_flattened_directories_are_no_components() -> None:
    files = {f"src/main/java/{path}": text for path, text in FILES.items()}
    files["src/main/java/src/App.py"] = "z = 1\n"
    layout = Layout(flatten=("src", "src/main", "src/main/java", "src/main/java/src"))
    _, result = _analyse(layout, files)
    assert set(result.components) == {
        ".",
        "src/main/java/src/api",
        "src/main/java/src/service",
        "src/main/java/src/db",
        "src/main/java/src/shared",
    }
    root = result.components["."]
    assert root.files == ["src/main/java/src/App.py"]
    assert root.values["code_breakdown"] == 1


def test_views_accept_groups_and_defined_components() -> None:
    graph, result = _analyse(
        Layout(roots=("src",), groups=(Defined("backend", ("service/", "db/")),))
    )
    internal = internal_view(result, graph, None)
    kinds = {row["path"]: row["kind"] for row in internal["components"]}
    assert kinds == {"src/api": DIRECTORY, "backend": GROUP, "src/shared": DIRECTORY}
    assert {"source": "src/api", "target": "backend", "count": 2} in internal["dependencies"]
    assert modules_under(result, "backend") == {"src/db/store.py", "src/service/logic.py"}
    incoming = external_view(result, graph, "backend", "incoming")["dependencies"]
    assert [row["component"] for row in incoming] == ["src/api"]
    worst = worst_view(result, "backend", 0.0, 10)["components"]
    assert {row["path"] for row in worst} == {"backend", "src/service", "src/db"}
    assert {row["kind"] for row in worst} == {GROUP, DIRECTORY}


# -- the maintainability model -----------------------------------------------------------------


def test_defined_components_are_the_maintainability_top_level_components() -> None:
    sources = {path: text.encode() for path, text in FILES.items()}
    sources["tools/build.py"] = b"x = 1\n"
    layout = Layout(roots=("src",), components=DEFINED_COMPONENTS)
    snapshot = analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model(), layout)
    assert snapshot.component_of("src/db/store.py") == "backend"
    assert snapshot.component_of("tools/build.py") == "(other)"
    # api uses service and shared; backend uses shared: shared and service's logic are exposed.
    assert snapshot.independence().users == {
        "src/service/logic.py": {"web"},
        "src/shared/util.py": {"backend", "web"},
    }


# -- configuration -----------------------------------------------------------------------------


CONFIG = """
[project]
source_roots = ["src"]

[maintainability]
component_depth = 2

[architecture]
components = [
  { name = "web", include = ["src/api/"] },
  { name = "backend", include = ["src/service/", "src/db/"], exclude = ["**/test_*.py"] },
]
groups = [{ name = "servers", include = ["web", "backend"] }]
flatten = ["src/main"]
"""


def test_the_layout_comes_from_configuration(git_repo: GitRepo) -> None:
    repo = git_repo({"spokeshave.toml": CONFIG})
    layout = layout_of(load_config(repo, environ={}))
    assert layout == Layout(
        roots=("src",),
        depth=2,
        components=(
            Defined("web", ("src/api/",)),
            Defined("backend", ("src/service/", "src/db/"), ("**/test_*.py",)),
        ),
        groups=(Defined("servers", ("web", "backend")),),
        flatten=("src/main",),
    )


@pytest.mark.parametrize(
    ("setting", "message"),
    [
        ('components = [{ name = "a" }]', r"components\[0\]\.include"),
        ('components = [{ name = "a", include = [] }]', r"components\[0\]\.include"),
        ('components = [{ name = "a", include = [""] }]', "non-empty glob"),
        ('components = [{ name = "(other)", include = ["x/"] }]', r"\.name"),
        ('components = [{ include = ["x/"] }]', r"\.name"),
        ('components = [{ name = "a", include = ["x/"], role = "x" }]', "unknown key 'role'"),
        ('components = [{ name = "a", include = ["x/"], exclude = "y/" }]', r"\.exclude"),
        (
            'components = [{ name = "a", include = ["x/"] }]\n'
            'groups = [{ name = "a", include = ["a"] }]',
            r"groups\[0\]\.name: a is defined twice",
        ),
        ('flatten = ["/"]', "architecture.flatten"),
    ],
)
def test_invalid_layouts_are_reported_at_load(
    git_repo: GitRepo, setting: str, message: str
) -> None:
    repo = git_repo({"spokeshave.toml": f"[architecture]\n{setting}\n"})
    with pytest.raises(ConfigError, match=message):
        load_config(repo, environ={})


def test_cli_uses_the_defined_components(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    config = (
        '[project]\nsource_roots = ["src"]\n\n[architecture]\n'
        'components = [{ name = "web", include = ["src/api/"] },'
        ' { name = "backend", include = ["src/service/", "src/db/"] }]\n'
        'groups = [{ name = "servers", include = ["web", "backend"] }]\n'
    )
    repo = git_repo({**FILES, "spokeshave.toml": config})

    assert main(["-C", str(repo), "architecture", "internal"]) == 0
    internal: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert main(["-C", str(repo), "architecture", "internal", "servers"]) == 0
    servers: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert main(["-C", str(repo), "ratings", "--component", "backend", "--format", "json"]) == 0
    ratings: dict[str, Any] = json.loads(capsys.readouterr().out)

    assert [(row["path"], row["kind"]) for row in internal["components"]] == [
        ("(other)", DEFINED),
        ("servers", GROUP),
    ]
    assert {row["path"] for row in servers["components"]} == {"web", "backend"}
    assert ratings["maintainability"] is not None


# -- review regressions ------------------------------------------------------------------------


def test_a_group_named_like_an_empty_source_root_is_no_second_root() -> None:
    layout = Layout(roots=("src", "frontend"), groups=(Defined("frontend", ("api/", "db/")),))
    _, result = _analyse(layout)
    assert result.roots == ("src",)
    assert result.system == pytest.approx(result.components["src"].architecture)


def test_worst_below_a_path_includes_nested_source_roots() -> None:
    files = {f"src/main/{path.removeprefix('src/')}": text for path, text in FILES.items()}
    files["src/tool.py"] = "x = 1\n"
    _, result = _analyse(Layout(roots=(".", "src/main")), files)
    paths = {row["path"] for row in worst_view(result, "src", 0.0, 20)["components"]}
    assert {"src/main", "src/main/api", "src/main/service"} <= paths


@pytest.mark.parametrize(
    ("setting", "key"),
    [
        ('[architecture]\nflatten = ["[z-a]"]', r"architecture\.flatten\[0\]"),
        (
            '[architecture]\ncomponents = [{ name = "a", include = ["src/[]x"] }]',
            r"components\[0\]\.include\[0\]",
        ),
        ('[scope]\nexclude = ["[z-a]"]', r"scope\.exclude\[0\]"),
        ('[architecture]\ncomponents = [{ name = "api/", include = ["x/"] }]', r"\.name"),
        ('[architecture]\ncomponents = [{ name = "./core", include = ["x/"] }]', r"\.name"),
        ('[architecture]\ngroups = [{ name = "web//ui", include = ["x/"] }]', r"\.name"),
        ('[architecture]\ngroups = [{ name = "..", include = ["x/"] }]', r"\.name"),
    ],
)
def test_invalid_globs_and_names_are_configuration_errors(
    git_repo: GitRepo, setting: str, key: str
) -> None:
    repo = git_repo({"spokeshave.toml": setting + "\n"})
    with pytest.raises(ConfigError, match=key):
        load_config(repo, environ={})


def test_with_defined_components_a_directory_is_no_component() -> None:
    graph, result = _analyse(Layout(roots=("src",), components=DEFINED_COMPONENTS))
    with pytest.raises(PathNotFoundError, match=r"architecture\.components"):
        internal_view(result, graph, "src/api")


def test_group_errors_surface_when_the_graph_is_built(git_repo: GitRepo) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    sources = {path: text.encode() for path, text in FILES.items()}
    layout = Layout(roots=("src",), groups=(Defined("src/db", ("api/",)),))
    snapshot = analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model(), layout)
    with pytest.raises(ConfigError, match="also the name"):
        snapshot.graph()

    config = '[project]\nsource_roots = ["src"]\n\n[architecture]\n'
    config += 'groups = [{ name = "src/db", include = ["api/"] }]\n'
    repo = git_repo({**FILES, "spokeshave.toml": config})
    response = repository_server(repo).handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "architecture_get_internal", "arguments": {}},
        }
    )
    assert response is not None
    result = response["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["error"].startswith("architecture.groups")
