"""Open-source health with network data (SPEC §9.5.2, §16.2): OSV advisories, release history,
the consent gate, the cache, the blocklist and the offline OSV database. No test reaches the
network: they pass their own fetch function."""

from __future__ import annotations

import json
import re
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo
from spokeshave import open_source
from spokeshave.cli import EXIT_OK, main
from spokeshave.inventory import Dependency
from spokeshave.network import Client, NetworkError
from spokeshave.open_source_data import Releases, enrich, releases
from spokeshave.osv import affects
from spokeshave.registries import Package

REFERENCE = datetime(2026, 6, 1, tzinfo=UTC)
LODASH = Dependency("npm", "lodash", "4.17.20", "package-lock.json", locked=True)
ADVISORY = {
    "id": "GHSA-test-0001",
    "aliases": ["CVE-2099-0001"],
    "summary": "Denial of service in a test package",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}
            ],
        }
    ],
    "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-400"]},
}
DEPS_DEV = "https://api.deps.dev/v3/systems/NPM/packages/lodash"
ROUTES: dict[tuple[str, str], Any] = {
    ("GET", "https://api.osv.dev/v1/vulns/GHSA-test-0001"): ADVISORY,
    ("GET", DEPS_DEV): {
        "versions": [
            {"versionKey": {"version": "4.17.20"}, "publishedAt": "2020-08-13T00:00:00Z"},
            {
                "versionKey": {"version": "4.17.21"},
                "publishedAt": "2021-02-20T00:00:00Z",
                "isDefault": True,
            },
            {"versionKey": {"version": "5.0.0-beta.1"}, "publishedAt": "2022-01-01T00:00:00Z"},
        ]
    },
    ("GET", f"{DEPS_DEV}/versions/4.17.20"): {"licenses": ["MIT"]},
    ("GET", f"{DEPS_DEV}/versions/4.17.21"): {"licenses": ["MIT"], "isDeprecated": False},
}


class Fake:
    """A stand-in for the network: answers known routes and records every request."""

    def __init__(self, routes: dict[tuple[str, str], Any] | None = None) -> None:
        self.routes = ROUTES if routes is None else routes
        self.requests: list[tuple[str, str, bytes | None]] = []

    def __call__(self, method: str, url: str, body: bytes | None) -> Any:
        self.requests.append((method, url, body))
        if url.endswith("/querybatch"):
            queries = json.loads(body or b"{}")["queries"]
            return {
                "results": [
                    {"vulns": [{"id": "GHSA-test-0001"}]}
                    if "lodash@" in query["package"]["purl"]
                    else {}
                    for query in queries
                ]
            }
        return self.routes.get((method, url))


def _settings(fake: Fake | None, **extra: Any) -> open_source.Settings:
    client = Client(enabled=fake is not None, fetch=fake)
    return open_source.Settings(client=client, reference=REFERENCE, **extra)


def _assess(
    dependencies: list[Dependency], settings: open_source.Settings
) -> list[open_source.Assessment]:
    data = enrich(dependencies, settings.client, settings.blocklist, settings.osv_database)
    return open_source.assess(dependencies, settings, data)


# -- consent, hosts, cache, blocklist -----------------------------------------------------------


def test_nothing_is_requested_without_consent() -> None:
    fake = Fake()
    client = Client(enabled=False, fetch=fake)

    data = enrich([LODASH], client, ())
    [item] = open_source.assess([LODASH], open_source.Settings(client=client), data)

    assert fake.requests == []
    assert (item.risks["vulnerability"], item.risks["freshness"], item.risks["activity"]) == (
        None,
        None,
        None,
    )
    assert any("need network" in note for note in data.notes)


@pytest.mark.parametrize("url", ["https://example.com/x", "http://api.osv.dev/v1/vulns/x"])
def test_only_allowed_hosts_over_https(url: str) -> None:
    with pytest.raises(NetworkError):
        Client(enabled=True, fetch=Fake()).get(url)


def test_responses_are_cached_for_a_day(tmp_path: Path) -> None:
    now = [1_000_000.0]
    fake = Fake()
    client = Client(enabled=True, fetch=fake, cache=tmp_path, clock=lambda: now[0])
    url = "https://api.osv.dev/v1/vulns/GHSA-test-0001"

    client.get(url)
    client.get(url)
    now[0] += 25 * 3600
    client.get(url)

    assert len(fake.requests) == 2


def test_blocklisted_packages_are_never_sent() -> None:
    fake = Fake()
    internal = Dependency("npm", "@acme/internal-ui", "1.2.3", "package-lock.json", locked=True)
    settings = _settings(fake, blocklist=(re.compile(r"^@acme/"),))

    [item, _] = _assess([internal, LODASH], settings)

    sent = " ".join(f"{url} {(body or b'').decode()}" for _, url, body in fake.requests)
    assert "acme" not in sent
    assert item.risks["vulnerability"] is None


# -- vulnerabilities --------------------------------------------------------------------------


def test_osv_advisories_set_the_vulnerability_risk() -> None:
    [item] = _assess([LODASH], _settings(Fake()))

    [advisory] = item.advisories
    assert (item.risks["vulnerability"], advisory.score, advisory.cwe) == ("medium", 5.3, (400,))
    assert advisory.fix_after("4.17.20") == "4.17.21"
    [finding] = [f for f in open_source.findings([item]) if f.prop == "vulnerability"]
    assert finding.message == "pkg:npm/lodash@4.17.20: GHSA-test-0001 (medium), fixed in 4.17.21."
    [security] = open_source.vulnerability_findings([item])
    assert (security.rule, security.tool, security.cwe) == (
        "security/spokeshave-open-source/ghsa-test-0001",
        "spokeshave-open-source",
        (1395,),  # depending on a vulnerable component; the library's CWE-400 stays above
    )


def test_an_advisory_can_be_excluded_by_its_alias() -> None:
    exclusion = open_source.Exclusion(reason="not reachable here", advisory="CVE-2099-0001")
    [item] = _assess([LODASH], _settings(Fake(), exclusions=(exclusion,)))

    assert (item.risks["vulnerability"], item.advisories) == ("none", ())


def test_the_offline_database_is_read_without_network(tmp_path: Path) -> None:
    folder = tmp_path / "osv-scanner" / "npm"
    folder.mkdir(parents=True)
    with zipfile.ZipFile(folder / "all.zip", "w") as archive:
        archive.writestr("GHSA-test-0001.json", json.dumps(ADVISORY))
    settings = _settings(None, osv_database=tmp_path)
    fixed = Dependency("npm", "lodash", "4.17.21", "package-lock.json", locked=True)

    vulnerable, safe = _assess([LODASH, fixed], settings)

    assert vulnerable.risks["vulnerability"] == "medium"
    assert safe.risks["vulnerability"] == "none"


@pytest.mark.parametrize(
    ("affected", "version", "expected"),
    [
        ({"versions": ["1.0.0"]}, "1.0.0", True),
        (
            {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]},
            "1.9.9",
            True,
        ),
        (
            {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]},
            "2.0.0",
            False,
        ),
        (
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0"}, {"last_affected": "1.4"}],
                    }
                ]
            },
            "1.4",
            True,
        ),
        (
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0"}, {"last_affected": "1.4"}],
                    }
                ]
            },
            "1.5",
            False,
        ),
        (
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "1.0.0"},
                            {"fixed": "1.1.0"},
                            {"introduced": "2.0.0"},
                        ],
                    }
                ]
            },
            "2.5.0",
            True,
        ),
        ({"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}, "1.0.0", False),
    ],
)
def test_osv_ranges(affected: dict[str, Any], version: str, expected: bool) -> None:
    assert affects(affected, version) is expected


# -- release history -----------------------------------------------------------------------------


def test_release_history_gives_freshness_activity_and_license() -> None:
    unlicensed = Dependency("npm", "lodash", "4.17.20", "package.json")  # no license in the lock

    [item] = _assess([unlicensed], _settings(Fake()))

    history = item.releases
    assert history is not None
    assert (item.risks["freshness"], round(history.freshness_years or 0, 1)) == ("critical", 5.3)
    assert item.risks["activity"] == "high"  # the latest release (a beta) is 4.4 years old
    assert (history.next, history.latest) == (("4.17.21", "2021-02-20"), ("4.17.21", "2021-02-20"))
    assert item.risks["license"] == "none"  # MIT, from deps.dev


def test_releases_after_head_do_not_count() -> None:
    package = Package(
        {"1.0.0": datetime(2020, 1, 1, tzinfo=UTC), "1.1.0": datetime(2027, 1, 1, tzinfo=UTC)}
    )
    history = releases(Dependency("npm", "x", "1.0.0", "p"), package, REFERENCE)

    assert (history.freshness, history.next) == ("none", None)


def test_deprecated_packages_have_critical_activity() -> None:
    package = Package({"1.0.0": datetime(2026, 5, 1, tzinfo=UTC)}, deprecated=True)

    assert releases(Dependency("npm", "x", "1.0.0", "p"), package, REFERENCE).activity == "critical"


def test_packagist_minified_metadata() -> None:
    from spokeshave import registries  # noqa: PLC0415

    url = "https://repo.packagist.org/p2/monolog/monolog.json"
    entries = [
        {"version": "3.5.0", "time": "2023-10-27T15:32:31+00:00", "license": ["MIT"]},
        {"version": "3.4.0", "time": "2023-06-21T08:46:11+00:00"},
    ]
    fake = Fake(
        {("GET", url): {"minified": "composer/2.0", "packages": {"monolog/monolog": entries}}}
    )
    package = registries.package(
        Client(True, fake), Dependency("composer", "monolog/monolog", "3.4.0", "c")
    )

    assert package is not None
    assert set(package.released) == {"3.5.0", "3.4.0"}
    assert package.licenses["3.4.0"] == "MIT"  # inherited from the entry before


def test_freshness_and_activity_ratings_use_age_shares() -> None:
    def item(years: float) -> open_source.Assessment:
        history = Releases("low", years, "none", 0.5, None, None)
        risks = dict.fromkeys(open_source.DIMENSIONS) | {"freshness": "low", "activity": "none"}
        return open_source.Assessment(LODASH, risks, releases=history)

    fresh = open_source.ratings([item(0.5)] * 10)
    stale = open_source.ratings([item(0.5)] * 6 + [item(6.0)] * 4)

    assert fresh.dimensions["freshness"] == 5.5
    assert stale.dimensions["freshness"] is not None
    assert stale.dimensions["freshness"] < 1.5
    assert fresh.dimensions["activity"] == 5.5


# -- end to end -----------------------------------------------------------------------------------


def _repository(git_repo: GitRepo, settings: str = "") -> Path:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4"}},
            "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
        },
    }
    return git_repo(
        {
            "package.json": '{"dependencies": {"lodash": "^4"}}',
            "package-lock.json": json.dumps(lock),
            "spokeshave.toml": settings,
        }
    )


def test_network_flag_brings_vulnerabilities_into_security_findings(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("spokeshave.network._urllib_fetch", Fake())
    repo = _repository(git_repo)

    assert main(["-C", str(repo), "findings", "--model", "security", "--format", "json"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out) == []  # no consent, no request

    arguments = [
        "-C",
        str(repo),
        "--network",
        "findings",
        "--model",
        "security",
        "--format",
        "json",
    ]
    assert main(arguments) == EXIT_OK
    [finding] = json.loads(capsys.readouterr().out)
    assert finding["rule"] == "security/spokeshave-open-source/ghsa-test-0001"
    assert finding["classification"]["cwe"] == ["CWE-1395"]
    assert len(finding["classification"]["categories"]) == 1


def test_mcp_lists_vulnerabilities_and_the_sbom_carries_them(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    monkeypatch.setattr("spokeshave.network._urllib_fetch", Fake())
    repo = _repository(git_repo, "[network]\nenabled = true\n")
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "opensource_get_vulnerabilities", "arguments": {}},
    }
    response = repository_server(repo).handle(request)
    assert response is not None
    result = response["result"]["structuredContent"]

    [row] = result["vulnerabilities"]
    assert (row["id"], row["fixed_in"], row["next"]) == (
        "GHSA-test-0001",
        "4.17.21",
        {"version": "4.17.21", "released": "2021-02-20"},
    )
    assert row["summary"].startswith('"""')  # third-party text is quoted

    assert main(["-C", str(repo), "sbom"]) == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    [vulnerability] = document["vulnerabilities"]
    assert vulnerability["ratings"][0]["method"] == "CVSSv31"
    assert vulnerability["affects"] == [{"ref": "pkg:npm/lodash@4.17.20"}]


# -- the change check (SPEC §11.3, §11.4) -----------------------------------------------------


def _lock(version: str, license_: str = "MIT") -> str:
    packages = {
        "": {"dependencies": {"lodash": "^4"}},
        "node_modules/lodash": {"version": version, "license": license_},
    }
    return json.dumps({"lockfileVersion": 3, "packages": packages})


def _check(repo: Path):  # type: ignore[no-untyped-def]
    from spokeshave.change import detect_change, run_check  # noqa: PLC0415
    from spokeshave.config import load_config  # noqa: PLC0415
    from spokeshave.model import load_model  # noqa: PLC0415

    config = load_config(repo, environ={})
    change = detect_change(repo, "main", staged=False)
    return run_check(repo, config, load_model(), change, models=("open-source",))


def test_a_fixable_critical_vulnerability_fails_the_change(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    critical = {
        **ADVISORY,
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }
    monkeypatch.setattr(
        "spokeshave.network._urllib_fetch",
        Fake({**ROUTES, ("GET", "https://api.osv.dev/v1/vulns/GHSA-test-0001"): critical}),
    )
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"lodash": "^4"}}',
            "package-lock.json": _lock("4.17.21"),
            "spokeshave.toml": "[network]\nenabled = true\n",
        }
    )
    (repo / "package-lock.json").write_text(_lock("4.17.20"), encoding="utf-8")  # a downgrade

    [verdict] = _check(repo).verdicts

    assert (verdict.model, verdict.failed) == ("open-source", True)
    assert "pkg:npm/lodash@4.17.20 vulnerability critical" in verdict.detail


def test_a_license_violation_needs_investigation_but_does_not_fail(git_repo: GitRepo) -> None:
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"lodash": "^4"}}',
            "package-lock.json": _lock("4.17.20"),
            "spokeshave.toml": '[objectives]\nopen_source_max_license_risk = "low"\n',
        }
    )
    (repo / "package-lock.json").write_text(_lock("4.17.21", "AGPL-3.0-only"), encoding="utf-8")

    [verdict] = _check(repo).verdicts

    assert (verdict.status, verdict.failed) == ("worsened", False)
    assert verdict.detail.startswith("needs investigation")


def test_unchanged_dependencies_pass(git_repo: GitRepo) -> None:
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"lodash": "^4"}}',
            "package-lock.json": _lock("4.17.20"),
        }
    )
    (repo / "README.md").write_text("x\n", encoding="utf-8")

    [verdict] = _check(repo).verdicts

    assert (verdict.status, verdict.failed) == ("achieved", False)
