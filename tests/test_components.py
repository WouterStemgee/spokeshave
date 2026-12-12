"""Component independence and entanglement (SPEC §9.1.5, §9.1.6)."""

from __future__ import annotations

import pytest

from spokeshave.components import (
    CYCLIC,
    INDIRECT_CYCLIC,
    TRANSITIVE,
    entanglement,
    independence,
)
from spokeshave.dependencies.graph import DependencyGraph, Reference


def _violations(lines: dict[tuple[str, str], int]) -> set[tuple[str, str, str]]:
    return {(v.source, v.target, v.kind) for v in entanglement(lines).violations}


def test_the_lightest_line_of_a_mutual_dependency_is_cyclic() -> None:
    lines = {("a", "b"): 5, ("b", "a"): 1}
    result = entanglement(lines)
    assert _violations(lines) == {("b", "a", CYCLIC)}
    assert result.degree == pytest.approx(100 * 1 / 6)


def test_a_longer_cycle_is_indirect() -> None:
    lines = {("a", "b"): 3, ("b", "c"): 2, ("c", "a"): 4}
    assert _violations(lines) == {("b", "c", INDIRECT_CYCLIC)}


def test_cycles_are_removed_until_none_remain() -> None:
    lines = {("a", "b"): 1, ("b", "a"): 2, ("b", "c"): 3, ("c", "b"): 4}
    assert _violations(lines) == {("a", "b", CYCLIC), ("b", "c", CYCLIC)}


def test_ties_are_broken_by_name() -> None:
    lines = {("b", "a"): 1, ("a", "b"): 1}
    assert _violations(lines) == {("a", "b", CYCLIC)}


def test_a_shortcut_past_a_heavier_path_is_transitive() -> None:
    lines = {("b", "c"): 5, ("c", "d"): 5, ("b", "d"): 1, ("d", "lib"): 1}
    assert _violations(lines) == {("b", "d", TRANSITIVE)}


def test_libraries_are_exempt_from_transitive_dependencies() -> None:
    lines = {("b", "c"): 5, ("c", "d"): 5, ("b", "d"): 1}
    assert _violations(lines) == set()


def test_a_lighter_path_does_not_make_a_line_transitive() -> None:
    lines = {("b", "c"): 1, ("c", "d"): 1, ("b", "d"): 5, ("d", "lib"): 1}
    assert _violations(lines) == set()


def test_without_lines_entanglement_is_not_measured() -> None:
    result = entanglement({})
    assert result.degree is None
    assert result.density is None


def test_density_is_lines_per_communicating_component() -> None:
    assert entanglement({("a", "b"): 1, ("b", "c"): 1}).density == pytest.approx(2 / 3)


def _graph(edges: list[tuple[str, str]], modules: list[str]) -> DependencyGraph:
    graph = DependencyGraph(modules=dict.fromkeys(modules, "python"))
    for source, target in edges:
        graph.add(source, Reference(1, target))
    return graph


def test_exposed_modules_are_used_from_another_component() -> None:
    graph = _graph(
        [("api/a.py", "core/b.py"), ("core/c.py", "core/b.py")],
        ["api/a.py", "core/b.py", "core/c.py"],
    )
    loc = {"api/a.py": 10, "core/b.py": 30, "core/c.py": 60}
    result = independence(graph, lambda path: path.split("/")[0], loc)
    assert result.users == {"core/b.py": {"api"}}
    assert result.percentage == pytest.approx(70.0)


def test_a_single_component_is_fully_independent() -> None:
    graph = _graph([("app/a.py", "app/b.py")], ["app/a.py", "app/b.py"])
    result = independence(graph, lambda path: "app", {"app/a.py": 5, "app/b.py": 5})
    assert result.percentage == pytest.approx(100.0)
