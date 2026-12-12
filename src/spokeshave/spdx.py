"""SPDX license expressions: `MIT`, `Apache-2.0 OR MIT`, `(MIT OR GPL-3.0-only) AND BSD-3-Clause`,
`GPL-2.0-only WITH Classpath-exception-2.0`. `WITH` binds tighter than `AND`, which binds tighter
than `OR` (SPDX specification, annex D)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+:-]+)")


@dataclass(frozen=True)
class Choice:
    """`OR`: any one of the terms may be chosen."""

    terms: tuple[Expression, ...]


@dataclass(frozen=True)
class Combination:
    """`AND`: all of the terms apply."""

    terms: tuple[Expression, ...]


Expression = str | Choice | Combination  # a license identifier (with its exception), or a node


class SpdxError(ValueError):
    """Not a valid SPDX license expression."""


LENGTH_LIMIT = 2000
DEPTH_LIMIT = 16


def parse(text: str) -> Expression:
    """The expression tree of `text`; raises `SpdxError` when it is malformed, longer than
    `LENGTH_LIMIT` or nested deeper than `DEPTH_LIMIT` (it is third-party text)."""
    if len(text) > LENGTH_LIMIT:
        raise SpdxError("expression too long")
    tokens = _tokens(text)
    _check_depth(tokens)
    expression, position = _choice(tokens, 0)
    if position != len(tokens):
        raise SpdxError(f"unexpected {tokens[position]!r}")
    return expression


def evaluate(expression: Expression, risk_of: Callable[[str], int]) -> int:
    """The risk of an expression as an index: a choice takes its least risky term, a combination
    its most risky one. An identifier with an exception counts as the identifier."""
    if isinstance(expression, str):
        return risk_of(expression.split(" WITH ", 1)[0])
    risks = [evaluate(term, risk_of) for term in expression.terms]
    return min(risks) if isinstance(expression, Choice) else max(risks)


def normalised(text: str) -> str:
    """A valid expression with its operators in upper case, as SPDX requires."""
    # Only standalone operators: `-or-later` inside an identifier stays as it is.
    return _OPERATOR.sub(lambda match: match.group(0).upper(), text)


_OPERATOR = re.compile(r"(?<![\w.+:-])(?:and|or|with)(?![\w.+:-])", re.IGNORECASE)


def identifiers(text: str) -> list[str]:
    """The license identifiers of a valid expression, exceptions left out."""
    found: list[str] = []
    pending = [parse(text)]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            found.append(node.split(" WITH ", 1)[0])
        else:
            pending.extend(node.terms)
    return sorted(found)


def is_valid(text: str) -> bool:
    try:
        parse(text)
    except SpdxError:
        return False
    return True


def _check_depth(tokens: list[str]) -> None:
    depth = 0
    for token in tokens:
        depth += {"(": 1, ")": -1}.get(token, 0)
        if depth > DEPTH_LIMIT:
            raise SpdxError("expression nested too deeply")


def _tokens(text: str) -> list[str]:
    tokens: list[str] = []
    position = 0
    while position < len(text.rstrip()):
        match = _TOKEN.match(text, position)
        if match is None:
            raise SpdxError(f"unexpected character at {position}")
        tokens.append(match.group(1))
        position = match.end()
    if not tokens:
        raise SpdxError("empty expression")
    return tokens


def _choice(tokens: list[str], position: int) -> tuple[Expression, int]:
    terms = []
    term, position = _combination(tokens, position)
    terms.append(term)
    while position < len(tokens) and tokens[position].upper() == "OR":
        term, position = _combination(tokens, position + 1)
        terms.append(term)
    return (terms[0] if len(terms) == 1 else Choice(tuple(terms))), position


def _combination(tokens: list[str], position: int) -> tuple[Expression, int]:
    terms = []
    term, position = _license(tokens, position)
    terms.append(term)
    while position < len(tokens) and tokens[position].upper() == "AND":
        term, position = _license(tokens, position + 1)
        terms.append(term)
    return (terms[0] if len(terms) == 1 else Combination(tuple(terms))), position


def _license(tokens: list[str], position: int) -> tuple[Expression, int]:
    if position >= len(tokens):
        raise SpdxError("expression ends early")
    token = tokens[position]
    if token == "(":
        inner, position = _choice(tokens, position + 1)
        if position >= len(tokens) or tokens[position] != ")":
            raise SpdxError("missing )")
        return inner, position + 1
    if token == ")" or token.upper() in ("AND", "OR", "WITH"):
        raise SpdxError(f"unexpected {token!r}")
    if position + 1 < len(tokens) and tokens[position + 1].upper() == "WITH":
        if position + 2 >= len(tokens) or tokens[position + 2] in ("(", ")"):
            raise SpdxError("WITH needs an exception")
        return f"{token} WITH {tokens[position + 2]}", position + 3
    return token, position + 1
