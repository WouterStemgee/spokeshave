"""The AI technology inventory (SPEC §9.5.5)."""

from __future__ import annotations

import json
import re

import pytest

from conftest import GitRepo
from spokeshave.ai_inventory import catalog, categories, technologies
from spokeshave.cli import EXIT_OK, main
from spokeshave.inventory import Dependency

_TYPES = {"npm", "pypi", "maven", "golang", "nuget", "gem", "composer", "cargo"}


def test_the_catalog_is_consistent() -> None:
    entries = catalog()["technology"]
    names = [entry["name"] for entry in entries]

    assert len(names) == len(set(names))
    assert all(entry["category"] in categories() for entry in entries)
    for entry in entries:
        for package in entry["packages"]:
            kind, _, name = package.partition(":")
            assert kind in _TYPES, package
            assert name, package
            assert re.fullmatch(r"[\w@./*:+-]+", name), package


@pytest.mark.parametrize(
    ("ecosystem", "name", "expected"),
    [
        ("npm", "@ai-sdk/anthropic", "Vercel AI SDK"),
        ("npm", "ai", "Vercel AI SDK"),
        ("pypi", "langchain-community", "LangChain"),
        ("maven", "org.springframework.ai:spring-ai-openai", "Spring AI"),
        ("nuget", "microsoft.semantickernel.core", "Semantic Kernel"),
        ("pypi", "mcp", "Model Context Protocol SDK"),
        ("pypi", "qdrant-client", "Qdrant"),
    ],
)
def test_packages_are_matched(ecosystem: str, name: str, expected: str) -> None:
    [found] = technologies([Dependency(ecosystem, name, "1.0.0", "manifest")])

    assert found.name == expected


def test_similar_names_are_not_matched() -> None:
    assert technologies([Dependency("npm", "ai-helper", "1.0.0", "package.json")]) == []
    assert technologies([Dependency("pypi", "openai-whisper-cli", "1.0", "requirements.txt")]) == []


def test_open_source_reports_ai_technologies(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    package = {
        "dependencies": {"@anthropic-ai/sdk": "0.30.0", "@modelcontextprotocol/sdk": "1.0.0"}
    }
    repo = git_repo({"package.json": json.dumps(package)})

    assert main(["-C", str(repo), "open-source", "--format", "json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert [(item["name"], item["manifests"]) for item in data["ai_technologies"]] == [
        ("Anthropic SDK", ["package.json"]),
        ("Model Context Protocol SDK", ["package.json"]),
    ]

    assert main(["-C", str(repo), "open-source"]) == EXIT_OK
    text = capsys.readouterr().out
    assert "AI technologies:\n  Generative AI SDKs\n    Anthropic SDK  (package.json)" in text
