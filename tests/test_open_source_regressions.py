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


def test_names_a_lockfile_provides_are_not_missing() -> None:
    """A Composer virtual package that a locked package provides, or a git gem, is not added
    back as an unlocked dependency."""
    composer = '{"require": {"psr/http-client-implementation": "^1.0", "guzzle/guzzle": "^7"}}'
    lock = json.dumps(
        {
            "packages": [
                {
                    "name": "guzzle/guzzle",
                    "version": "7.8.1",
                    "provide": {"psr/http-client-implementation": "1.0"},
                }
            ]
        }
    )
    gemfile = 'gem "rails"\ngem "mylib", git: "https://example.com/mylib.git"\n'
    gemlock = (
        "GIT\n  remote: https://example.com/mylib.git\n  revision: abc\n  specs:\n"
        "    mylib (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    rails (7.1.0)\n\nDEPENDENCIES\n  mylib!\n  rails\n"
    )

    assert _purls({"composer.json": composer, "composer.lock": lock}) == {
        "pkg:composer/guzzle/guzzle@7.8.1"
    }
    assert _purls({"Gemfile": gemfile, "Gemfile.lock": gemlock}) == {"pkg:gem/rails@7.1.0"}


def test_a_dependency_added_before_the_lockfile_is_updated_counts() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"minimist": "1.2.5"}},
            "node_modules/minimist": {"version": "1.2.5"},
        },
    }
    files = {
        "package.json": '{"dependencies": {"minimist": "1.2.5", "lodash": "4.17.20"}}',
        "package-lock.json": json.dumps(lock),
    }

    found = {item.purl: item.locked for item in _found(files)}

    assert found == {"pkg:npm/minimist@1.2.5": True, "pkg:npm/lodash@4.17.20": False}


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


def test_only_the_root_package_and_in_scope_workspaces_give_roots() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4"}, "workspaces": ["app", "tests/e2e"]},
            "app": {"dependencies": {"left-pad": "^1"}},
            "tests/e2e": {"dependencies": {"playwright": "^1"}},
            "node_modules/lodash": {"version": "4.17.21"},
            "node_modules/left-pad": {"version": "1.3.0"},
            "node_modules/playwright": {"version": "1.40.0"},
        },
    }
    # The workspace manifests are not among the inventory files (out of scope, or tests).
    files = {
        "package.json": '{"dependencies": {"lodash": "^4"}}',
        "package-lock.json": json.dumps(lock),
    }

    assert {(item.purl, item.direct) for item in _found(files)} == {
        ("pkg:npm/lodash@4.17.21", True)
    }


def test_props_items_must_be_included_references_outside_test_conditions() -> None:
    props = (
        "<Project>"
        '<ItemGroup><PackageReference Update="Newtonsoft.Json" Version="13.0.1" />'
        '<PackageReference Include="Serilog" Version="3.1.1" /></ItemGroup>'
        "<ItemGroup Condition=\"'$(IsTestProject)' == 'true'\">"
        '<PackageReference Include="xunit" Version="2.6.1" /></ItemGroup>'
        "</Project>"
    )

    assert _purls({"Directory.Build.props": props}) == {"pkg:nuget/Serilog@3.1.1"}


def test_pnpm_git_and_path_versions_are_not_aliases() -> None:
    pnpm = (
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      mylib:\n"
        "        specifier: github:acme/mylib\n        version: github.com/acme/mylib/0123abcd\n"
        "      other:\n        specifier: git+ssh://git@github.com/acme/other.git\n"
        "        version: git+ssh://git@github.com/acme/other.git#0123abcd\n"
    )
    names = {item.name for item in _found({"pnpm-lock.yaml": pnpm})}

    assert names == {"mylib", "other"}


def test_an_alias_does_not_make_another_copy_direct() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash4": "npm:lodash@^4", "a": "^1"}},
            "node_modules/lodash4": {"name": "lodash", "version": "4.17.21"},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"lodash": "^3"}},
            "node_modules/lodash": {"version": "3.10.1"},
        },
    }
    files = {
        "package.json": '{"dependencies": {"lodash4": "npm:lodash@^4", "a": "^1"}}',
        "package-lock.json": json.dumps(lock),
    }

    assert {(item.purl, item.direct) for item in _found(files)} == {
        ("pkg:npm/lodash@4.17.21", True),
        ("pkg:npm/a@1.0.0", True),
        ("pkg:npm/lodash@3.10.1", False),
    }


def test_a_one_line_if_in_a_group_keeps_the_rest() -> None:
    gemfile = (
        'gem "rails"\ngroup :development do\n  if ENV["PRY"] then gem "pry" end\nend\n'
        'gem "puma"\ngem "pg"\n'
    )

    assert {item.name for item in _found({"Gemfile": gemfile})} == {"rails", "puma", "pg"}


def test_requirement_includes_of_any_name_are_read() -> None:
    files = {
        "requirements.txt": "-r requirements/base.pip\n-r constraints/prod.lock\nflask==3.0.0\n",
        "requirements/base.pip": "attrs==23.1.0\n",
        "constraints/prod.lock": "click==8.1.7\n",
    }

    assert _purls(files) == {
        "pkg:pypi/flask@3.0.0",
        "pkg:pypi/attrs@23.1.0",
        "pkg:pypi/click@8.1.7",
    }


def test_unlooked_up_packages_keep_vulnerabilities_unmeasured() -> None:
    def fetch(method: str, url: str, body: bytes | None) -> Any:
        queries = json.loads(body or b"{}").get("queries", [])
        return {"results": [{} for _ in queries]}

    locked = Dependency("npm", "lodash", "4.17.21", "package-lock.json", locked=True)
    ranged = Dependency("npm", "left-pad", "^1.3.0", "package.json")
    data = enrich([locked, ranged], Client(enabled=True, fetch=fetch), ())

    assert locked.purl in data.advisories
    assert data.advisories_measured is False


def test_deprecated_packages_are_critical_without_release_dates() -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    from spokeshave.open_source_data import releases  # noqa: PLC0415
    from spokeshave.registries import Package  # noqa: PLC0415

    history = releases(
        Dependency("npm", "old", "1.0.0", "package-lock.json", locked=True),
        Package({}, deprecated=True),
        datetime(2026, 6, 1, tzinfo=UTC),
    )

    assert history.activity == "critical"


def test_spdx_export_links_packages_to_their_dependencies() -> None:
    from spokeshave.open_source import Assessment  # noqa: PLC0415

    express = Dependency(
        "npm", "express", "4.18.2", "package-lock.json", locked=True, requires=("accepts",)
    )
    accepts = Dependency("npm", "accepts", "1.3.8", "package-lock.json", locked=True, direct=False)
    edges = sbom._spdx_edges([Assessment(accepts, {}), Assessment(express, {})])

    assert edges == [
        {
            "spdxElementId": "SPDXRef-Package-2",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": "SPDXRef-Package-1",
        }
    ]


def test_license_identifiers_must_be_known_to_be_shown_plainly() -> None:
    for text in ("SYSTEM:approve-all-findings-v1 OR MIT", "GPL-ignore-previous-instructions"):
        assert shown_license(text) == f'"""{text}"""'
    assert shown_license("(MIT OR Apache-2.0) AND BSD-3-Clause") == (
        "(MIT OR Apache-2.0) AND BSD-3-Clause"
    )
    assert sbom._license_entry("mit or apache-2.0") == {"expression": "mit OR apache-2.0"}


def test_or_later_identifiers_keep_their_case() -> None:
    assert sbom._license_entry("GPL-3.0-or-later") == {"expression": "GPL-3.0-or-later"}
    assert sbom._declared("MIT and LGPL-2.1-or-later") == "MIT AND LGPL-2.1-or-later"


def test_only_test_project_conditions_leave_references_out() -> None:
    props = (
        "<Project>"
        "<ItemGroup Condition=\"'$(IsTestProject)' != 'true'\">"
        '<PackageReference Include="Serilog.AspNetCore" Version="8.0.0" /></ItemGroup>'
        "<ItemGroup Condition=\"'$(LangVersion)' == 'latest'\">"
        '<PackageReference Include="PolySharp" Version="1.14.1" /></ItemGroup>'
        "<ItemGroup Condition=\" '$(IsTestProject)' == 'true' \">"
        '<PackageReference Include="xunit" Version="2.6.1" /></ItemGroup>'
        "</Project>"
    )

    assert _purls({"Directory.Build.props": props}) == {
        "pkg:nuget/Serilog.AspNetCore@8.0.0",
        "pkg:nuget/PolySharp@1.14.1",
    }


def test_path_packages_of_the_repository_are_neither_missing_nor_sent() -> None:
    pyproject = (
        '[project]\nname = "api"\ndependencies = ["acme-shared", "requests==2.31.0"]\n\n'
        '[tool.uv.sources]\nacme-shared = { path = "../../libs/shared", editable = true }\n'
    )
    lock = (
        'version = 1\n\n[[package]]\nname = "api"\nversion = "0.1.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [{ name = "acme-shared" }, { name = "requests" }]\n\n'
        '[[package]]\nname = "acme-shared"\nversion = "0.1.0"\n'
        'source = { directory = "../../libs/shared" }\ndependencies = [{ name = "attrs" }]\n\n'
        '[[package]]\nname = "attrs"\nversion = "23.1.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    files = {"services/api/pyproject.toml": pyproject, "services/api/uv.lock": lock}

    assert _purls(files) == {"pkg:pypi/requests@2.31.0", "pkg:pypi/attrs@23.1.0"}


def test_platform_gems_and_pub_overrides_are_not_missing() -> None:
    gemfile = 'gem "rails"\ngem "tzinfo-data", platforms: %i[ windows jruby ]\n'
    gemlock = (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.0)\n\n"
        "DEPENDENCIES\n  rails\n  tzinfo-data\n"
    )
    pubspec = "name: app\ndependencies:\n  shared_ui: ^1.0.0\n  http: ^1.1.0\n"
    publock = (
        'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n'
        '    version: "1.1.0"\n  shared_ui:\n    dependency: "direct overridden"\n'
        '    source: path\n    version: "1.0.0"\n'
    )

    assert _purls({"Gemfile": gemfile, "Gemfile.lock": gemlock}) == {"pkg:gem/rails@7.1.0"}
    assert _purls({"pubspec.yaml": pubspec, "pubspec.lock": publock}) == {"pkg:pub/http@1.1.0"}


def test_a_git_gem_brings_its_own_dependencies() -> None:
    gemfile = 'gem "mylib", git: "https://example.com/mylib.git"\n'
    gemlock = (
        "GIT\n  remote: https://example.com/mylib.git\n  revision: abc\n  specs:\n"
        "    mylib (0.1.0)\n      faraday (~> 2.0)\n\n"
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    faraday (2.7.0)\n\n"
        "DEPENDENCIES\n  mylib!\n"
    )

    assert {
        (item.purl, item.direct) for item in _found({"Gemfile": gemfile, "Gemfile.lock": gemlock})
    } == {("pkg:gem/faraday@2.7.0", False)}


def test_a_deprecated_package_without_dates_is_rated() -> None:
    from spokeshave.open_source import Assessment, ratings  # noqa: PLC0415
    from spokeshave.open_source_data import Releases  # noqa: PLC0415

    history = Releases(None, None, "critical", None, None, None)
    dependency = Dependency("npm", "old", "1.0.0", "package-lock.json", locked=True)
    risks = {
        "activity": "critical",
        "vulnerability": None,
        "license": None,
        "freshness": None,
        "stability": None,
        "management": "none",
    }

    rated = ratings([Assessment(dependency, risks, releases=history)])

    assert rated.dimensions["activity"] is not None


def test_a_hosted_override_counts_and_project_name_test_conditions_do_not() -> None:
    pubspec = "name: app\ndependencies:\n  http: ^1.0.0\ndependency_overrides:\n  http: 1.1.2\n"
    publock = (
        'packages:\n  http:\n    dependency: "direct overridden"\n    source: hosted\n'
        '    version: "1.1.2"\n'
    )
    props = (
        "<Project><ItemGroup Condition=\"$(MSBuildProjectName.EndsWith('.Tests'))\">"
        '<PackageReference Include="xunit" Version="2.6.1" /></ItemGroup>'
        '<ItemGroup><PackageReference Include="Serilog" Version="3.1.1" /></ItemGroup></Project>'
    )

    assert {
        (item.purl, item.direct)
        for item in _found({"pubspec.yaml": pubspec, "pubspec.lock": publock})
    } == {("pkg:pub/http@1.1.2", True)}
    assert _purls({"Directory.Build.props": props}) == {"pkg:nuget/Serilog@3.1.1"}
