"""Dependency inventory and open-source health (SPEC §9.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import GitRepo
from spokeshave.cli import EXIT_OK, main
from spokeshave.inventory import Dependency, inventory
from spokeshave.open_source import (
    assess,
    license_rating,
    license_risk,
    management_risk,
    ratings,
    stability_risk,
    unmanaged,
    vulnerability_rating,
)

FILES = {
    "web/package.json": (
        b'{"dependencies": {"react": "^18.2.0", "@scope/ui": "1.0.0"},'
        b' "devDependencies": {"vitest": "1"}}'
    ),
    "web/package-lock.json": (
        b'{"lockfileVersion": 3, "packages": {"":'
        b' {"dependencies": {"react": "^18.2.0", "@scope/ui": "1.0.0"}},'
        b' "node_modules/react": {"version": "18.2.0", "license": "MIT",'
        b' "dependencies": {"loose-envify": "^1.1.0"}},'
        b' "node_modules/@scope/ui": {"version": "1.0.0"},'
        b' "node_modules/loose-envify": {"version": "1.4.0"},'
        b' "node_modules/vitest": {"version": "1.0.0", "dev": true}}}'
    ),
    "api/requirements.txt": b"requests==2.31.0\nflask>=2.0 # web\n-r other.txt\n",
    "api/requirements-dev.txt": b"pytest==7\n",
    "svc/go.mod": (
        b"module example.com/svc\n\nrequire (\n\tgithub.com/spf13/cobra v1.8.0\n"
        b"\tgolang.org/x/sys v0.15.0 // indirect\n)\n"
    ),
    "rs/Cargo.toml": (
        b'[dependencies]\nserde = "1"\nlocal = { path = "../local" }\n'
        b'[dev-dependencies]\ninsta = "1"\n'
    ),
    "rs/Cargo.lock": (
        b'[[package]]\nname = "serde"\nversion = "1.0.193"\n'
        b'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
        b'[[package]]\nname = "local"\nversion = "0.1.0"\n'
    ),
    "java/pom.xml": (
        b'<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><guava.version>32.1.0-jre'
        b"</guava.version></properties><dependencies><dependency><groupId>com.google.guava</groupId>"
        b"<artifactId>guava</artifactId><version>${guava.version}</version></dependency><dependency>"
        b"<groupId>junit</groupId><artifactId>junit</artifactId><version>4.13</version><scope>test</scope>"
        b"</dependency></dependencies></project>"
    ),
    "rb/Gemfile.lock": (
        b"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.8)\n    rails (7.1.2)\n"
        b"      rack (>= 2)\n\nDEPENDENCIES\n  rails (~> 7.1)\n"
    ),
    "mono/pnpm-lock.yaml": (
        b"lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n      prettier:\n"
        b"        specifier: ^3\n        version: 3.0.0\n\n  apps/api:\n    dependencies:\n"
        b"      hono:\n"
        b"        specifier: ^4\n        version: 4.6.1(typescript@5.0.0)\n\npackages:\n"
    ),
    "mono/apps/api/package.json": b'{"dependencies": {"hono": "^4"}}',
}


def _found() -> dict[str, Dependency]:
    dependencies, notes = inventory(FILES)
    assert notes == []
    return {dependency.purl: dependency for dependency in dependencies}


def test_inventory_reads_lockfiles_and_leaves_out_development_dependencies() -> None:
    found = _found()
    assert set(found) == {
        "pkg:npm/react@18.2.0",
        "pkg:npm/%40scope/ui@1.0.0",
        "pkg:npm/loose-envify@1.4.0",
        "pkg:npm/hono@4.6.1",
        "pkg:pypi/requests@2.31.0",
        "pkg:pypi/flask",
        "pkg:golang/github.com/spf13/cobra@v1.8.0",
        "pkg:golang/golang.org/x/sys@v0.15.0",
        "pkg:cargo/serde@1.0.193",
        "pkg:maven/com.google.guava/guava@32.1.0-jre",
        "pkg:gem/rack@3.0.8",
        "pkg:gem/rails@7.1.2",
    }
    assert found["pkg:npm/react@18.2.0"].direct
    assert not found["pkg:npm/loose-envify@1.4.0"].direct
    assert found["pkg:npm/react@18.2.0"].license == "MIT"
    assert found["pkg:pypi/requests@2.31.0"].locked
    assert not found["pkg:pypi/flask"].locked
    assert found["pkg:npm/hono@4.6.1"].locked  # through the workspace-root lockfile


def test_unreadable_files_are_noted_not_fatal() -> None:
    dependencies, notes = inventory({"package-lock.json": b"{not json", "go.mod": b"module x\n"})
    assert dependencies == []
    assert notes == ["skipped package-lock.json: JSONDecodeError"]


@pytest.mark.parametrize(
    ("expression", "risk"),
    [
        ("MIT", "none"),
        ("Apache-2.0 OR GPL-3.0-only", "none"),
        ("MIT AND GPL-3.0-only", "medium"),
        ("(LGPL-2.1-or-later OR MPL-2.0)", "low"),
        ("AGPL-3.0-only", "critical"),
        ("CC-BY-NC-4.0", "high"),
        ("Proprietary-Thing", "high"),
        (None, None),
    ],
)
def test_license_classes(expression: str | None, risk: str | None) -> None:
    assert license_risk(expression) == risk


@pytest.mark.parametrize(
    ("version", "risk"),
    [
        ("1.2.3", "none"),
        ("0.9.1", "medium"),
        ("2.0.0-rc.1", "medium"),
        ("^1.2", None),
        (None, None),
    ],
)
def test_stability(version: str | None, risk: str | None) -> None:
    assert stability_risk(version) == risk


def test_management() -> None:
    assert management_risk(Dependency("npm", "a", "1.0.0", "p", locked=True)) == "none"
    assert management_risk(Dependency("npm", "a", "^1", "p")) == "low"
    maven = Dependency("maven", "g:a", "1", "pom.xml", lockable=False)
    assert management_risk(maven) == "none"  # Maven has no lockfile
    assert management_risk(Dependency("generic", "x", None, "lib/x.jar", managed=False)) == "high"


def test_unmanaged_copies_are_recognised() -> None:
    found = unmanaged(
        {
            "lib/commons-lang3-3.12.0.jar": None,
            "gradle/wrapper/gradle-wrapper.jar": None,
            "static/jquery.min.js": ["/*! jQuery v3.6.0 | (c) OpenJS Foundation */"],
            "static/app.js": ["const x = 1;"],
        }
    )
    assert [(d.name, d.version) for d in found] == [
        ("commons-lang3", "3.12.0"),
        ("jquery", "3.6.0"),
    ]


def test_step_ratings() -> None:
    assert license_rating(["none", "none"]) == 5.5
    assert license_rating(["low", "low"]) == 3.5
    assert license_rating(["critical"]) == 0.5
    assert vulnerability_rating(["none"]) == 5.5
    assert vulnerability_rating(["high"]) == 2.5


def test_ratings_leave_unmeasured_dimensions_out() -> None:
    result = ratings(assess([Dependency("npm", "a", "1.0.0", "p", locked=True, license="MIT")]))
    assert result.dimensions["vulnerability"] is None
    assert result.dimensions["license"] == 5.5
    assert result.overall == 5.5


def test_open_source_command(git_repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    files = {
        "package.json": '{"dependencies": {"left-pad": "^1.3.0"}}',
        "app.js": "module.exports = 1;\n",
    }
    repo: Path = git_repo(files)

    assert main(["-C", str(repo), "open-source", "--format", "json"]) == EXIT_OK

    data = json.loads(capsys.readouterr().out)
    assert [item["purl"] for item in data["dependencies"]] == ["pkg:npm/left-pad"]
    assert data["dependencies"][0]["risks"]["management"] == "low"


def test_mcp_lists_open_source_risks(git_repo: GitRepo) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    repo = git_repo(
        {
            "package.json": '{"dependencies": {"left-pad": "^1.3.0", "next": "15.0.0-rc.0"}}',
            "static/jquery.min.js": "/*! jQuery v3.6.0 | (c) OpenJS Foundation */\n",
        }
    )
    server = repository_server(repo)
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "opensource_get_risks", "arguments": {}},
    }
    response = server.handle(request)
    assert response is not None
    result = response["result"]["structuredContent"]

    assert [item["purl"] for item in result["dependencies"]] == [
        "pkg:generic/jquery@3.6.0",
        "pkg:npm/next@15.0.0-rc.0",
    ]
    assert result["dependencies"][0]["risks"]["management"] == "high"
    assert result["dependencies"][0]["risks"]["vulnerability"] is None


def test_open_source_findings_have_no_triage_status(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"agpl-lib": "1.0.0"}},
            "node_modules/agpl-lib": {"version": "1.0.0", "license": "AGPL-3.0-only"},
        },
    }
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"agpl-lib": "1.0.0"}}',
            "package-lock.json": json.dumps(lock),
        }
    )
    arguments = ["-C", str(repo), "findings", "--model", "open-source", "--format", "json"]
    assert main(arguments) == EXIT_OK
    [finding] = json.loads(capsys.readouterr().out)

    assert (finding["rule"], finding["severity"], finding["status"]) == (
        "open-source/license",
        "critical",
        None,
    )
    triage = ["-C", str(repo), "triage", finding["fingerprint"], "--status", "ACCEPTED"]
    assert main([*triage, "--evidence", "package.json:1 internal use only"]) == 2
    assert "open_source.exclude" in capsys.readouterr().err
