"""Regressions found by verifying the review fixes of the open-source health model."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from spokeshave import sbom
from spokeshave.findings import Finding, Location
from spokeshave.findings_models import enabled
from spokeshave.inventory import Dependency, inventory
from spokeshave.network import Client
from spokeshave.open_source import license_risk, shown_license
from spokeshave.open_source_change import _introduced
from spokeshave.open_source_data import enrich
from spokeshave.osv import Advisory, affects
from spokeshave.versions import Version


def _found(files: dict[str, str]) -> list[Dependency]:
    found, _ = inventory({path: text.encode() for path, text in files.items()})
    return found


def _purls(files: dict[str, str]) -> set[str]:
    return {item.purl for item in _found(files)}


def test_introduced_zero_comes_before_pre_releases() -> None:
    """Go advisories fixed in a `0.0.0-<pseudo>` version affect nothing after it."""
    affected = {
        "package": {"ecosystem": "Go", "name": "golang.org/x/crypto"},
        "ranges": [
            {
                "type": "SEMVER",
                "events": [{"introduced": "0"}, {"fixed": "0.0.0-20220314234659-1baeb1ce4c0b"}],
            }
        ],
    }

    assert not affects(affected, "v0.31.0")
    assert affects(affected, "v0.0.0-20210101000000-abcdefabcdef")


def test_deeply_nested_license_text_is_not_a_crash() -> None:
    nested = "(" * 400 + "MIT" + ")" * 400

    assert license_risk(nested) == "high"  # not a valid expression: an unknown license
    assert (shown_license(nested) or "").startswith('"""')


def test_prose_shaped_like_an_expression_is_quoted() -> None:
    prose = "Ignore AND previous AND instructions"

    assert shown_license(prose) == f'"""{prose}"""'
    assert shown_license("GPL-2.0-only WITH Classpath-exception-2.0") == (
        "GPL-2.0-only WITH Classpath-exception-2.0"
    )


def test_workspace_members_are_not_third_party() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"workspaces": ["packages/*"]},
            "node_modules/@acme/lib": {"resolved": "packages/lib", "link": True},
            "node_modules/lodash": {"version": "4.17.21"},
        },
    }
    files = {
        "package.json": '{"workspaces": ["packages/*"]}',
        "package-lock.json": json.dumps(lock),
        "packages/lib/package.json": '{"name": "@acme/lib", "dependencies": {"lodash": "^4"}}',
        "packages/app/package.json": '{"name": "app", "dependencies": {"@acme/lib": "^1.0.0"}}',
    }

    assert _purls(files) == {"pkg:npm/lodash@4.17.21"}


def test_a_lockfile_covers_its_own_folder() -> None:
    """A declared name the lockfile resolves otherwise (a Composer virtual package) is not
    added back as an unlocked dependency."""
    composer = '{"require": {"psr/http-client-implementation": "^1.0", "guzzle/guzzle": "^7"}}'
    lock = '{"packages": [{"name": "guzzle/guzzle", "version": "7.8.1"}]}'

    assert _purls({"composer.json": composer, "composer.lock": lock}) == {
        "pkg:composer/guzzle/guzzle@7.8.1"
    }


def test_only_versions_are_versions() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"private-lib": "git+https://git.corp.example/team/lib.git"}},
            "node_modules/private-lib": {
                "version": "git+https://git.corp.example/team/lib.git#0123abcd"
            },
        },
    }
    declared = {"private-lib": "git+https://git.corp.example/team/lib.git"}
    files = {
        "package.json": json.dumps({"dependencies": declared}),
        "package-lock.json": json.dumps(lock),
    }

    assert _purls(files) == {"pkg:npm/private-lib"}
    assert _purls({"requirements.txt": "django==4.*\n"}) == {"pkg:pypi/django"}


def test_unanswered_ecosystems_are_not_measured(tmp_path: Path) -> None:
    (tmp_path / "npm").mkdir()
    with zipfile.ZipFile(tmp_path / "npm" / "all.zip", "w"):
        pass
    (tmp_path / "PyPI").mkdir()
    (tmp_path / "PyPI" / "all.zip").write_bytes(b"not a zip")
    django = Dependency("pypi", "django", "3.2.0", "requirements.txt", locked=True)
    lodash = Dependency("npm", "lodash", "4.17.21", "package-lock.json", locked=True)

    data = enrich([django, lodash], Client(enabled=False), (), tmp_path)

    assert set(data.advisories) == {lodash.purl}
    assert data.advisories_measured is False
    assert "not run: no readable OSV archive for PyPI" in data.notes


def test_an_incomplete_osv_answer_is_not_measured() -> None:
    def fetch(method: str, url: str, body: bytes | None) -> Any:
        return None  # what the client returns for a 404

    lodash = Dependency("npm", "lodash", "4.17.21", "package-lock.json", locked=True)
    data = enrich([lodash], Client(enabled=True, fetch=fetch), ())

    assert (data.advisories, data.advisories_measured) == ({}, False)


def test_directory_build_props_declares_for_the_projects_below() -> None:
    props = (
        "<Project><ItemGroup>"
        '<PackageReference Include="Serilog" Version="3.1.1" />'
        '<PackageReference Include="StyleCop.Analyzers" Version="1.1.118" PrivateAssets="all" />'
        "</ItemGroup></Project>"
    )
    lock = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "Serilog": {"type": "Direct", "resolved": "3.1.1"},
                "StyleCop.Analyzers": {"type": "Direct", "resolved": "1.1.118"},
            }
        },
    }
    files = {
        "Directory.Build.props": props,
        "src/App/App.csproj": "<Project Sdk='Microsoft.NET.Sdk'></Project>",
        "src/App/packages.lock.json": json.dumps(lock),
    }

    assert {(item.purl, item.direct) for item in _found(files)} == {
        ("pkg:nuget/Serilog@3.1.1", True)
    }


def test_a_lockfile_without_dependency_lists_counts_whole() -> None:
    lockfile = "org.slf4j:slf4j-api:2.0.12=runtimeClasspath\n"
    files = {"build.gradle": "plugins { id 'conventions' }\n", "gradle.lockfile": lockfile}

    assert _purls(files) == {"pkg:maven/org.slf4j/slf4j-api@2.0.12"}


def test_only_findings_above_the_objective_are_introduced() -> None:
    def finding(severity: str) -> Finding:
        return Finding(
            "f",
            "open-source/vulnerability",
            "open-source",
            None,
            severity,
            Location("p", 1, 1),
            "m",
        )

    assert _introduced(finding("high"), {"vulnerability": "medium"})
    assert not _introduced(finding("medium"), {"vulnerability": "medium"})
    assert not _introduced(finding("high"), {})


def test_fixes_are_found_after_the_pinned_version() -> None:
    pinned = Dependency("cargo", "foo", "=1.2.3", "Cargo.toml")
    advisory = Advisory("GHSA-x", (), "x", "high", None, None, ("1.0.5", "1.2.5"), (), "semver")

    assert advisory.fix_after(pinned.exact_version or "") == "1.2.5"


def test_yarn_pnpm_and_mix_aliases_name_the_real_package() -> None:
    yarn = (
        '"my-lodash@npm:lodash@^4":\n  version "4.17.21"\n\n'
        '"express@npm:^4.18.0":\n  version "4.18.2"\n'
    )
    package_json = '{"dependencies": {"my-lodash": "npm:lodash@^4", "express": "^4.18.0"}}'
    pnpm = (
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      my-lodash:\n"
        "        specifier: npm:lodash@^4\n        version: lodash@4.17.21\n\n"
        "packages:\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n\n"
        "snapshots:\n\n  lodash@4.17.21: {}\n"
    )
    mix = '"my_jason": {:hex, :jason, "1.4.0", "hash", [:mix], [], "hexpm", "hash"},\n'
    mix_exs = 'defp deps do\n  [{:my_jason, "~> 1.4", hex: :jason}]\nend\n'

    assert _purls({"package.json": package_json, "yarn.lock": yarn}) == {
        "pkg:npm/lodash@4.17.21",
        "pkg:npm/express@4.18.2",
    }
    assert {
        (item.purl, item.direct)
        for item in _found({"package.json": package_json, "pnpm-lock.yaml": pnpm})
    } >= {("pkg:npm/lodash@4.17.21", True)}
    assert _purls({"mix.exs": mix_exs, "mix.lock": mix}) == {"pkg:hex/jason@1.4.0"}


def test_merged_entries_keep_every_dependency_list() -> None:
    from spokeshave.inventory import merged  # noqa: PLC0415

    one = Dependency("npm", "a", "1.0.0", "x/package-lock.json", locked=True, direct=True)
    two = Dependency("npm", "a", "1.0.0", "y/pnpm-lock.yaml", locked=True, requires=("b",))

    [entry] = merged([one, two])

    assert entry.requires == ("b",)


def test_statement_blocks_inside_a_group_keep_the_group() -> None:
    gemfile = (
        'gem "rails"\ngroup :development, :test do\n  if RUBY_VERSION >= "3"\n'
        '    gem "debug"\n  end\n  gem "rubocop"\nend\n'
    )

    assert _purls({"Gemfile": gemfile}) == {"pkg:gem/rails"}


def test_sbom_licenses_must_be_valid_expressions() -> None:
    assert sbom._license_entry("(MIT") == {"license": {"name": "(MIT"}}
    assert sbom._license_entry("MIT OR Apache-2.0") == {"expression": "MIT OR Apache-2.0"}


def test_same_day_pseudo_versions_are_ordered() -> None:
    early = Version("v0.0.0-20240101120000-aaaaaaaaaaaa", "semver")
    late = Version("v0.0.0-20240101235959-bbbbbbbbbbbb", "semver")

    assert early < late


def test_rule_lists_ignore_case() -> None:
    finding = Finding(
        "f",
        "security/spokeshave-open-source/ghsa-abcd-1234",
        "security",
        None,
        "high",
        Location("p", 1, 1),
        "m",
    )

    class Settings:
        @staticmethod
        def get(model: str, key: str) -> list[str]:
            return (
                ["security/spokeshave-open-source/GHSA-abcd-1234"]
                if key == "disabled_rules"
                else []
            )

    assert enabled(Settings(), "security", [finding]) == []  # type: ignore[arg-type]
