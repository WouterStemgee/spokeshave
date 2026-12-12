"""Unit extraction against the normative fixtures in tests/fixtures/units (SPEC §8, §19)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import lizard
import pytest

from spokeshave.units import extract

FIXTURES = Path(__file__).parent / "fixtures" / "units"
SOURCES = sorted(path for path in FIXTURES.iterdir() if path.suffix != ".json")


@pytest.mark.parametrize("source", SOURCES, ids=[path.name for path in SOURCES])
def test_units_match_the_fixture(source: Path) -> None:
    expected = json.loads((FIXTURES / f"{source.name}.json").read_text(encoding="utf-8"))
    facts = extract(source.name, source.read_text(encoding="utf-8"))

    assert facts.loc == expected["loc"]
    assert [dataclasses.asdict(unit) for unit in facts.units] == expected["units"]


@pytest.mark.parametrize("source", SOURCES, ids=[path.name for path in SOURCES])
def test_line_count_agrees_with_the_reference_extractor(source: Path) -> None:
    text = source.read_text(encoding="utf-8")
    assert (
        extract(source.name, text).loc
        == lizard.analyze_file.analyze_source_code(source.name, text).nloc
    )


def test_python_receivers_are_not_parameters() -> None:
    facts = extract(
        "a.py",
        "class A:\n"
        "    def m(self, x):\n        return x\n\n"
        "    @classmethod\n    def c(cls):\n        return cls\n",
    )
    assert [(unit.name, unit.parameters) for unit in facts.units] == [("A.m", 1), ("A.c", 0)]


def test_docstrings_are_not_lines_of_code() -> None:
    facts = extract("a.py", '"""Module."""\n\ndef f():\n    """Doc."""\n    return 1\n')
    assert facts.code_lines == frozenset({3, 5})


def test_nested_units_are_separate() -> None:
    text = (
        "function outer(a) {\n"
        "  function inner(b) {\n    if (b) { return 1; }\n    return 2;\n  }\n"
        "  return inner(a);\n}\n"
    )
    names = [unit.name for unit in extract("a.js", text).units]
    assert names == ["outer", "inner"]


def test_go_methods_are_qualified_with_their_receiver() -> None:
    text = "package x\nfunc (r *Repo) Save() {}\nfunc (Repo) Load() {}\nfunc (s Set[T]) Add() {}\n"
    assert [unit.name for unit in extract("a.go", text).units] == [
        "Repo.Save",
        "Repo.Load",
        "Set.Add",
    ]


def test_reader_follows_the_language_not_the_extension() -> None:
    text = "export const f = (a: number) => a > 1 ? 1 : 2;\n"
    assert [unit.name for unit in extract("a.mts", text, "source.ts").units] == ["f"]


def test_php_parameters_are_the_declared_variables() -> None:
    """A default value neither swallows the next parameter nor adds the `$` text it quotes."""
    code = "<?php\nfunction f($text = '$name', $b = \"{$x}\", int ...$rest) {\n  return 1;\n}\n"
    assert [unit.parameters for unit in extract("a.php", code).units] == [3]


def test_scala_methods_end_at_their_own_brace() -> None:
    """Braces in strings, character literals and (nested) block comments do not count, and a
    nested method's lines are not the enclosing method's, except the line it starts on."""
    code = (
        "object A {\n"
        "  def outer(x: Int): Int = {\n"
        "    def inner(y: Int): Int = {\n"
        "      y * 2\n"
        "    }\n"
        '    val s = """\n'
        "      }\n"
        '    """\n'
        "    val c = '}'\n"
        "    inner(x) + 1\n"
        "  }\n"
        "\n"
        "  def next(z: Int): Int = {\n"
        "    z\n"
        "  }\n"
        "}\n"
    )
    units = {unit.name: unit for unit in extract("A.scala", code).units}
    assert (units["outer"].end_line, units["outer"].loc) == (11, 8)
    assert (units["inner"].start_line, units["inner"].end_line, units["inner"].loc) == (3, 5, 3)
    assert (units["next"].start_line, units["next"].end_line) == (13, 15)


@pytest.mark.parametrize(
    ("signature", "count"),
    [
        ("function f($a = <<<'EOT'\nhello $name\nEOT, $b = 1)", 2),  # nowdoc text is not code
        ("function g($é, $b,)", 2),  # non-ASCII names; a trailing comma
        ("function h(array $o = ['a' => 1, 'b' => 2], ?int ...$rest)", 2),
        ("function k()", 0),
    ],
)
def test_php_parameter_lists(signature: str, count: int) -> None:
    code = f"<?php\n{signature} {{\n  return 1;\n}}\n"

    assert [unit.parameters for unit in extract("a.php", code).units] == [count]


def test_scala_expression_bodies_end_before_the_next_definition() -> None:
    code = (
        "object A {\n"
        "  def f(c: Boolean): Int = if (c) {\n"
        "    1\n"
        "  } else {\n"
        "    2\n"
        "  }\n"
        "\n"
        "  def p(x: Int) {\n"
        "    println(x)\n"
        "  }\n"
        "  def m(x: Int) = x match {\n"
        '    case 1 => "a"\n'
        '    case _ => "b"\n'
        "  }\n"
        "  def h(f: Int => Int): Int => Int = { y =>\n"
        "    f(y)\n"
        "  }\n"
        "}\n"
    )
    ends = {unit.name: (unit.start_line, unit.end_line) for unit in extract("A.scala", code).units}

    assert ends == {"f": (2, 6), "p": (8, 10), "m": (11, 14), "h": (15, 17)}
