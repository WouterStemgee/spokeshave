"""Security and reliability: SARIF import, ratings, scanners and the change check (SPEC §9.3)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo, write
from spokeshave.change import detect_change, run_check
from spokeshave.cli import EXIT_OK, main
from spokeshave.config import load_config
from spokeshave.findings import Finding, Location
from spokeshave.model import load_model
from spokeshave.sarif import SarifError, import_findings, load
from spokeshave.security import deduplicated, rating


def _sarif(
    results: list[dict[str, Any]], rules: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": "Semgrep OSS", "rules": rules or []}}, "results": results}
        ],
    }


def _result(rule: str, uri: str, line: int, **extra: Any) -> dict[str, Any]:
    location = {
        "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}
    }
    return {
        "ruleId": rule,
        "locations": [location],
        "message": {"text": "matched: secret()"},
        **extra,
    }


RULES = [
    {
        "id": "py.sqli",
        "shortDescription": {"text": "Formatted SQL query"},
        "properties": {"tags": ["CWE-89: SQL Injection"], "security-severity": "8.1"},
    }
]


def test_sarif_results_become_findings_with_rule_text_cwe_and_severity(tmp_path: Path) -> None:
    data = _sarif([_result("py.sqli", "app/db.py", 3)], RULES)

    [finding] = import_findings(data, "security", tmp_path, lambda path: ["a", "b", "query(x)"])

    assert finding.rule == "security/opengrep/py.sqli"
    assert finding.cwe == (89,)
    assert finding.severity == "high"
    assert "Formatted SQL query" in finding.message
    assert "secret()" not in finding.message  # result messages can quote code (SPEC §16.5)


def test_sarif_outside_the_repository_is_dropped_and_suppressions_accepted(tmp_path: Path) -> None:
    suppressed = _result(
        "py.sqli", "app/a.py", 1, suppressions=[{"kind": "inSource", "justification": "ok"}]
    )
    data = _sarif(
        [
            _result("py.sqli", "../etc/passwd", 1),
            _result("py.sqli", "https://x/y.py", 1),
            suppressed,
        ],
        RULES,
    )

    found = import_findings(data, "security", tmp_path, lambda path: [""])

    assert [(f.location.path, f.status) for f in found] == [("app/a.py", "ACCEPTED")]


@pytest.mark.parametrize("text", ["not json", '{"runs": 1}', '{"version": "1.0", "runs": []}'])
def test_invalid_sarif_is_rejected(text: str) -> None:
    with pytest.raises(SarifError):
        load(text)


def _finding(severity: str, category: str | None = None, **extra: Any) -> Finding:
    return Finding(
        f"sha256:{severity}{category}",
        "security/x",
        "security",
        None,
        severity,
        Location("a.py", 1, 1),
        "m",
        categories=(category,) if category else (),
        **extra,
    )


@pytest.mark.parametrize(
    ("severities", "expected"),
    [
        ([], 5.5),
        (["information"], 5.5),
        (["medium", "medium"], 4.5),
        (["high"], 3.5),
        (["critical"], 2.5),
    ],
)
def test_security_rating_table(severities: list[str], expected: float) -> None:
    assert (
        rating([_finding(level, str(index)) for index, level in enumerate(severities)]) == expected
    )


def test_triaged_findings_do_not_count_for_the_rating() -> None:
    assert rating([_finding("critical", status="ACCEPTED")]) == 5.5


def test_tools_reporting_the_same_cwe_on_the_same_line_merge() -> None:
    first = _finding("medium", cwe=(89,), tool="bandit")
    second = Finding(
        "sha256:0",
        "security/opengrep/x",
        "security",
        None,
        "high",
        Location("a.py", 1, 1),
        "m",
        cwe=(89,),
        tool="opengrep",
    )
    [merged] = deduplicated([first, second])
    assert merged.fingerprint == "sha256:0"
    assert merged.severity == "high"
    assert merged.tool == "bandit, opengrep"


def _check(repo: Path, models: tuple[str, ...]):  # type: ignore[no-untyped-def]
    config = load_config(repo, environ={})
    return run_check(
        repo, config, load_model(), detect_change(repo, "main", staged=False), models=models
    )


def test_the_change_check_reports_introduced_security_findings(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": "import hashlib\n\n\ndef digest(data):\n    return data\n"})
    write(repo, {"app.py": "import hashlib\n\n\ndef digest(data):\n    return hashlib.md5(data)\n"})

    result = _check(repo, ("security",))

    assert [(f.rule, f.change) for f in result.findings] == [
        ("security/spokeshave/weak-hash", "introduced")
    ]
    verdict = result.verdicts[0]
    assert (verdict.model, verdict.status, verdict.failed) == ("security", "worsened", False)


def test_existing_findings_are_not_introduced_and_removed_ones_are_fixed(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": "import hashlib\n\nA = hashlib.md5(b'x')\nB = 1\n"})
    write(repo, {"app.py": "import hashlib\n\nB = 2\n"})

    result = _check(repo, ("security",))

    assert result.findings == []
    assert [(f.rule, f.change) for f in result.resolved] == [
        ("security/spokeshave/weak-hash", "fixed")
    ]


def test_a_finding_above_the_objective_fails_the_verdict(git_repo: GitRepo) -> None:
    repo = git_repo(
        {"app.py": "x = 1\n", "spokeshave.toml": '[objectives]\nsecurity_max_severity = "medium"\n'}
    )
    write(repo, {"app.py": "import requests\n\nrequests.get('https://x', verify=False)\n"})

    verdict = _check(repo, ("security",)).verdicts[0]

    assert verdict.failed is True


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks is not installed")
def test_a_secret_in_the_change_always_fails(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": "x = 1\n"})
    # Assembled at run time so the repository never holds anything shaped like a real key.
    fake = "sk_" + "live_" + "51H8xYz" + "AbCdEfGhIjKlMnOpQr"
    write(repo, {"app.py": f'STRIPE = "{fake}"\n'})

    result = _check(repo, ("security",))

    assert "security/secret" in [f.rule for f in result.findings]
    assert result.verdicts[0].failed is True
    assert fake not in json.dumps([f.to_dict() for f in result.findings])


def test_import_sarif_and_list_security_findings(
    git_repo: GitRepo, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"app/db.py": "def q(x):\n    return x\n"})
    report = tmp_path / "scan.sarif"
    report.write_text(
        json.dumps(_sarif([_result("py.sqli", "app/db.py", 2)], RULES)), encoding="utf-8"
    )

    assert main(["-C", str(repo), "import-sarif", str(report)]) == EXIT_OK
    capsys.readouterr()
    assert main(["-C", str(repo), "findings", "--model", "security", "--format", "json"]) == EXIT_OK

    found = json.loads(capsys.readouterr().out)
    assert [f["rule"] for f in found] == ["security/opengrep/py.sqli"]
    assert found[0]["classification"]["cwe"] == ["CWE-89"]


def test_mcp_security_findings_and_guardrails(git_repo: GitRepo) -> None:
    from spokeshave.mcp import repository_server  # noqa: PLC0415

    repo = git_repo(
        {"app.py": "import pickle\n\n\ndef load(blob):\n    return pickle." + "loads(blob)\n"}
    )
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
        result: dict[str, Any] = response["result"]["structuredContent"]
        return result

    listed = call("security_get_findings", {"severity_min": "medium"})
    guard = call(
        "guardrails_quality_check",
        {"filename": "new.py", "code_snippet": "import os\nos.system('rm ' + name)\n"},
    )

    assert [f["rule"] for f in listed["findings"]] == ["security/spokeshave/unsafe-deserialization"]
    by_top25 = call("security_get_findings", {"model": "cwe-top25"})
    assert by_top25["categories_from"] == "cwe-top25"
    assert by_top25["findings"][0]["classification"]["categories"]
    assert guard["passed"] is False
    assert [f["rule"] for f in guard["security"]] == ["security/spokeshave/command-injection"]


def test_explain_knows_the_built_in_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "security/spokeshave/sql-injection"]) == EXIT_OK
    assert "parameterised" in capsys.readouterr().out


# -- security models and the CWE benchmark (SPEC §9.3.2, §9.3.3) ------------------------------


def test_findings_get_categories_and_benchmark_severity(git_repo: GitRepo) -> None:
    from spokeshave.findings_models import analyse  # noqa: PLC0415
    from spokeshave.system import working_snapshot  # noqa: PLC0415

    repo = git_repo({"app.py": "import hashlib\n\nA = hashlib.md5(b'x')\n"})
    config = load_config(repo, environ={})
    snapshot = working_snapshot(repo, config, load_model())

    [finding] = analyse(repo, config, snapshot, "security", run_scanners=False).findings

    assert finding.categories == ("A02:2021",)
    assert finding.severity == "medium"
    assert finding.measure is not None
    assert finding.measure.metric == "cwe_benchmark_cvss"
    assert finding.to_dict()["classification"]["references"][0] == (
        "https://cwe.mitre.org/data/definitions/328.html"
    )


def test_the_deployment_type_chooses_the_attack_vector() -> None:
    from spokeshave.security_models import benchmark_score  # noqa: PLC0415

    network = benchmark_score((89,), "public-facing")
    local = benchmark_score((89,), "internal")
    assert network is not None
    assert local is not None
    assert network != local


def test_secrets_stay_critical_whatever_the_benchmark() -> None:
    from spokeshave.security_models import scored  # noqa: PLC0415

    secret = Finding(
        "sha256:s",
        "security/secret",
        "security",
        None,
        "critical",
        Location("a.py", 1, 1),
        "m",
        cwe=(798,),
    )
    assert scored([secret], "internal")[0].severity == "critical"


@pytest.mark.parametrize(
    ("section", "name"), [("security", "pci-dss-4"), ("reliability", "owasp-top10-2021")]
)
def test_unknown_or_unavailable_models_are_configuration_errors(
    git_repo: GitRepo, section: str, name: str
) -> None:
    from spokeshave.config import ConfigError  # noqa: PLC0415

    repo = git_repo({"spokeshave.toml": f'[{section}]\nmodel = "{name}"\n'})
    with pytest.raises(ConfigError):
        load_config(repo, environ={})


def test_every_shipped_model_maps_the_built_in_rules() -> None:
    from spokeshave.builtin_rules import RULES  # noqa: PLC0415
    from spokeshave.config import SECURITY_MODELS  # noqa: PLC0415
    from spokeshave.security_models import categorize  # noqa: PLC0415

    # CWE-489 (active debug code) is not in MITRE's OWASP Top Ten 2021 view: uncategorised there.
    unmapped = {("owasp-top10-2021", "security/spokeshave/debug-enabled")}
    for model in ("owasp-top10-2021", "owasp-top10-2025"):
        for rule in (rule for rule in RULES if rule.model == "security"):
            if (model, rule.rule_id) in unmapped:
                continue
            finding = Finding(
                "x", rule.rule_id, "security", None, "low", Location("a", 1, 1), "m", cwe=rule.cwe
            )
            assert categorize([finding], model)[0].categories, (model, rule.rule_id)
    assert "owasp-top10-2021" in SECURITY_MODELS


# -- review of the security models ------------------------------------------------------------


def _security_finding(rule: str, cwe: tuple[int, ...], severity: str = "critical") -> Finding:
    return Finding("x", rule, "security", None, severity, Location("a.py", 1, 1), "m", cwe=cwe)


@pytest.mark.parametrize("deployment", ["public-facing", "connected", "internal", "physical"])
def test_every_catalog_cwe_has_a_score_in_every_deployment(deployment: str) -> None:
    from spokeshave.builtin_rules import RULES  # noqa: PLC0415
    from spokeshave.security_models import _benchmark, benchmark_score, scored  # noqa: PLC0415

    assert all(len(row) == 4 for row in _benchmark("cwe-benchmark-2026").values())
    for rule in RULES:
        assert benchmark_score(rule.cwe, deployment) is not None, rule.rule_id
    # A tool's critical result with a catalog CWE takes the benchmark's severity, not its own.
    [result] = scored([_security_finding("security/codeql/sqli", (89,))], deployment)
    assert result.measure is not None
    assert result.measure.metric == "cwe_benchmark_cvss"


def test_less_exposure_never_borrows_a_higher_score() -> None:
    from spokeshave.security_models import benchmark_score  # noqa: PLC0415

    # CWE-489 has CVEs with the Network vector only: the others take that upper bound.
    scores = [benchmark_score((489,), d) for d in ("public-facing", "internal", "physical")]
    assert scores[0] == scores[1] == scores[2]


def test_inherited_cwes_have_one_category() -> None:
    import json  # noqa: PLC0415
    from importlib import resources  # noqa: PLC0415

    folder = resources.files("spokeshave").joinpath("data", "security_models")
    for entry in folder.iterdir():
        mapping = json.loads(entry.read_text(encoding="utf-8"))["cwe"]
        assert all(len(categories) == 1 for categories in mapping.values()), entry.name


@pytest.mark.parametrize(
    ("model", "cwe", "expected"),
    [
        # ISO/IEC 5055 places these through its own hierarchy (view 1305).
        ("iso-5055-reliability", 416, ("CWE-672",)),
        ("iso-5055-reliability", 130, ("CWE-119",)),
        ("iso-5055-reliability", 457, ("CWE-665",)),
        ("iso-5055-reliability", 597, ("CWE-595",)),
        ("owasp-top10-2021", 37, ("A01:2021",)),
    ],
)
def test_categories_follow_mitre_hierarchies(model: str, cwe: int, expected: tuple[str]) -> None:
    from spokeshave.security_models import categorize  # noqa: PLC0415

    [finding] = categorize([_security_finding("security/x/y", (cwe,))], model)
    assert finding.categories == expected


def test_triage_labels_win_over_the_benchmark_but_not_for_secrets() -> None:
    from dataclasses import replace  # noqa: PLC0415

    from spokeshave.security_models import scored  # noqa: PLC0415
    from spokeshave.triage import Decision, apply  # noqa: PLC0415

    weak, secret = scored(
        [
            replace(_security_finding("security/spokeshave/weak-hash", (328,)), fingerprint="w"),
            replace(_security_finding("security/secret", (798,)), fingerprint="s"),
        ],
        "public-facing",
    )
    labels = {"impact": "LOW", "exploitability": "LOW"}
    decisions = [
        Decision(item.fingerprint, item.rule, "WILL_FIX", "me", "2026-12-12T00:00:00Z", **labels)
        for item in (weak, secret)
    ]

    weak_after, secret_after = apply([weak, secret], decisions)

    assert (weak_after.severity, weak_after.measure) == ("low", None)
    assert secret_after.severity == "critical"


def test_information_results_are_not_promoted() -> None:
    from spokeshave.security_models import scored  # noqa: PLC0415

    [finding] = scored([_security_finding("security/x/y", (89,), "information")], "public-facing")
    assert finding.severity == "information"


def test_the_rating_names_the_model_and_its_source(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"a.py": "import hashlib\n\nh = hashlib.md5(b'x')\n"})

    assert main(["-C", str(repo), "ratings", "--format", "json"]) == EXIT_OK
    security = json.loads(capsys.readouterr().out)["security"]
    assert security["model"] == "owasp-top10-2021"
    assert security["model_source"].startswith("MITRE CWE 5.0")
    assert security["categories"]["A02:2021"] == "Cryptographic Failures"


@pytest.mark.parametrize(
    ("cwe", "expected"),
    [
        (89, {"N": 7.62, "A": 7.74, "L": 6.29, "P": 6.29}),
        (79, {"N": 5.77, "A": 5.14, "L": 5.57, "P": 5.57}),
        (798, {"N": 8.7, "A": 7.86, "L": 6.65, "P": 5.77}),
        (502, {"N": 8.61, "A": 7.34, "L": 7.28, "P": 7.28}),
        (489, {"N": 8.35, "A": 8.35, "L": 8.35, "P": 8.35}),
    ],
)
def test_benchmark_values_are_pinned(cwe: int, expected: dict[str, float]) -> None:
    """A rebuilt benchmark that moves these values must update them on purpose."""
    from spokeshave.security_models import _benchmark  # noqa: PLC0415

    assert _benchmark("cwe-benchmark-2026")[str(cwe)] == expected


def test_benchmark_means_never_round_up_into_a_higher_band() -> None:
    import importlib.util  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    script = Path(__file__).resolve().parents[1] / "scripts" / "build_cwe_benchmark.py"
    spec = importlib.util.spec_from_file_location("build_cwe_benchmark", script)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module._mean([7.0] * 24 + [6.9]) == 6.99
    assert module._mean([7.0, 7.0]) == 7.0
