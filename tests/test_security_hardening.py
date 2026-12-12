"""Regression tests for the independent review of the security and reliability models: scanner
safety, suppressions, secret handling, SARIF robustness, scope and the change check."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo, commit, git, write
from spokeshave import scanners
from spokeshave.change import detect_change, run_check
from spokeshave.cli import EXIT_OK, main
from spokeshave.config import ConfigError, load_config
from spokeshave.findings import Finding, Location
from spokeshave.findings_models import analyse, imported_findings, store_sarif
from spokeshave.model import load_model
from spokeshave.sarif import SarifError, import_findings, load
from spokeshave.security import SECRET_RULE, Located, above, deduplicated, fingerprints
from spokeshave.system import working_snapshot

_FAKE = "ak_" + "9f8e7d6c" + "5b4a"
GITLEAKS = pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks is not installed")
# Assembled at run time so the repository never holds anything shaped like a real token.
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"


def _sarif(results: list[dict[str, Any]], *, driver: str = "Semgrep OSS", **run: Any) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": driver, "rules": []}}, "results": results, **run}
            ],
        }
    )


def _result(rule: str, uri: str, line: int, **extra: Any) -> dict[str, Any]:
    location = {
        "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}
    }
    return {"ruleId": rule, "locations": [location], **extra}


def _analyse(repo: Path, model: str = "security", environ: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    config = load_config(repo, environ=environ or {})
    return analyse(repo, config, working_snapshot(repo, config, load_model()), model)


def _check(repo: Path, models: tuple[str, ...], **detect: Any):  # type: ignore[no-untyped-def]
    config = load_config(repo, environ={})
    change = detect_change(repo, "main", staged=detect.pop("staged", False), **detect)
    return run_check(repo, config, load_model(), change, models=models)


def _identify(repo: Path) -> None:
    """A git author for the triage ledger, also on machines without a global identity."""
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test@example.com")


def _executable(path: Path, text: str = "#!/bin/sh\nexit 0\n") -> Path:
    """A program file that `PATH` lookup finds: Windows needs an extension from PATHEXT."""
    if sys.platform == "win32":
        path = path.with_suffix(".bat")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


# 1. A repository never chooses what runs.


def test_repository_configuration_cannot_name_scanner_programs(git_repo: GitRepo) -> None:
    repo = git_repo({"spokeshave.toml": '[tools]\nruff = "tools/scan"\n'})

    with pytest.raises(ConfigError, match=r"\[tools\]"):
        load_config(repo, environ={})


def test_programs_inside_the_repository_are_never_run(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = git_repo({".gitignore": ".venv/\n"})
    _executable(repo / "bin" / "gitleaks")
    ruff = _executable(repo / ".venv" / "bin" / "ruff")
    outside = _executable(tmp_path / "tools" / "bandit")
    inside = [str(repo / "bin"), str(repo / ".venv" / "bin"), "bin"]
    monkeypatch.setenv("PATH", os.pathsep.join([*inside, os.environ["PATH"]]))
    config = load_config(repo, environ={"SPOKESHAVE__TOOLS__BANDIT": str(outside)})

    assert scanners._tool(config, "gitleaks", repo) is None  # tracked by nobody, not ignored
    found = scanners._tool(config, "ruff", repo)
    assert found is not None
    assert Path(found) == ruff  # Windows paths compare without case
    assert scanners._tool(config, "bandit", repo) == str(outside)


# 2. Inline suppressions and repository scanner configuration do not hide secrets.


@GITLEAKS
def test_gitleaks_allow_comments_and_repository_allowlists_are_ignored(git_repo: GitRepo) -> None:
    allowlist = '[extend]\nuseDefault = true\n[allowlist]\npaths = ["src/.*"]\n'
    repo = git_repo({"src/app.py": "x = 1\n", ".gitleaks.toml": allowlist})
    git(repo, "checkout", "-q", "-b", "feature")
    write(repo, {"src/app.py": f'GH = "{TOKEN}"  # gitleaks:allow\n'})
    commit(repo)

    found = _analyse(repo).findings
    result = _check(repo, ("security",))

    assert SECRET_RULE in [finding.rule for finding in found]
    assert result.verdicts[0].failed is True


# 3. and 4. Imported SARIF is stored safely and without the code it quotes.


def test_import_sarif_never_writes_through_a_symbolic_link(
    git_repo: GitRepo, tmp_path: Path
) -> None:
    repo = git_repo({"a.py": "x = 1\n"})
    outside = tmp_path / "outside.txt"
    outside.write_text("keep\n", encoding="utf-8")
    (repo / ".spokeshave" / "sarif" / "security").mkdir(parents=True)
    (repo / ".spokeshave" / "sarif" / "security" / "report.sarif").symlink_to(outside)
    report = tmp_path / "report.sarif"
    report.write_text(_sarif([_result("r", "a.py", 1)]), encoding="utf-8")

    with pytest.raises(SarifError):
        store_sarif(repo, report, "security")
    assert outside.read_text(encoding="utf-8") == "keep\n"


def test_import_sarif_refuses_a_linked_directory(git_repo: GitRepo, tmp_path: Path) -> None:
    repo = git_repo({"a.py": "x = 1\n"})
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (repo / ".spokeshave").symlink_to(elsewhere, target_is_directory=True)
    report = tmp_path / "report.sarif"
    report.write_text(_sarif([_result("r", "a.py", 1)]), encoding="utf-8")

    with pytest.raises(SarifError):
        store_sarif(repo, report, "security")
    assert list(elsewhere.iterdir()) == []


def test_stored_sarif_keeps_no_snippets_or_messages(git_repo: GitRepo, tmp_path: Path) -> None:
    repo = git_repo({"a.py": "x = 1\n"})
    raw = _result(
        "generic-api-key",
        "a.py",
        1,
        message={"text": f"found {TOKEN}"},
        codeFlows=[{"message": {"text": TOKEN}}],
    )
    raw["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": TOKEN}
    report = tmp_path / "gl.sarif"
    report.write_text(_sarif([raw], driver="gitleaks"), encoding="utf-8")

    stored = store_sarif(repo, report, "security")

    assert TOKEN not in stored.read_text(encoding="utf-8")
    found, _ = imported_findings(repo, "security", lambda path: ["x = 1"])
    assert [(f.rule, f.severity, f.cwe) for f in found] == [(SECRET_RULE, "critical", (798,))]


# 5. Secret fingerprints do not hash the secret.


def test_secret_fingerprints_do_not_depend_on_the_value() -> None:
    def digest(value: str) -> str:
        lines = {"a.py": [f'DB_PASSWORD = "{value}"']}
        return fingerprints([Located(SECRET_RULE, "a.py", 1)], lines)[0]

    assert digest("Summer2024!") == digest("Winter2025?")
    assert (
        digest("Summer2024!")
        != fingerprints([Located(SECRET_RULE, "a.py", 1)], {"a.py": ['API_TOKEN = "Summer2024!"']})[
            0
        ]
    )


# 6. and 7. The change check judges the right version, and only new secrets.


@GITLEAKS
def test_a_staged_secret_fails_even_when_the_working_tree_lost_it(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": "x = 1\n"})
    write(repo, {"app.py": f'GH = "{TOKEN}"\n'})
    git(repo, "add", "app.py")
    write(repo, {"app.py": "x = 2\n"})

    assert _check(repo, ("security",), staged=True).verdicts[0].failed is True


@GITLEAKS
def test_an_unstaged_secret_does_not_fail_a_staged_check(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": "x = 1\n"})
    write(repo, {"app.py": "x = 2\n"})
    git(repo, "add", "app.py")
    write(repo, {"app.py": f'GH = "{TOKEN}"\n'})

    assert _check(repo, ("security",), staged=True).verdicts[0].failed is False


@GITLEAKS
def test_pre_push_scans_the_pushed_commits(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": "x = 1\n"})
    git(repo, "checkout", "-q", "-b", "feature")
    write(repo, {"app.py": f'GH = "{TOKEN}"\n'})
    commit(repo, "add")
    write(repo, {"app.py": "x = 1\n"})
    commit(repo, "remove")

    result = _check(repo, ("security",), head="HEAD")

    assert result.verdicts[0].failed is True


@GITLEAKS
def test_an_old_secret_is_not_introduced_by_an_unrelated_edit(git_repo: GitRepo) -> None:
    repo = git_repo({"app.py": f'import os\n\nGH = "{TOKEN}"\n'})
    write(repo, {"app.py": f'import os\n\nGH = "{TOKEN}"\n\n\ndef f():\n    return 1\n'})

    result = _check(repo, ("security",))

    assert result.verdicts[0].failed is False
    assert SECRET_RULE not in [finding.rule for finding in result.findings]


# 8. Deduplication.


def _finding(rule: str, tool: str, fingerprint: str, cwe: int = 798) -> Finding:
    return Finding(
        fingerprint,
        rule,
        "security",
        None,
        "high",
        Location("a.py", 1, 1),
        "m",
        cwe=(cwe,),
        tool=tool,
    )


@pytest.mark.parametrize("order", [("sha256:0", "sha256:f"), ("sha256:f", "sha256:0")])
def test_a_secret_survives_deduplication(order: tuple[str, str]) -> None:
    secret = replace_severity(_finding(SECRET_RULE, "gitleaks", order[0]), "critical")
    credential = _finding("security/spokeshave/hardcoded-credential", "spokeshave", order[1])

    [merged] = deduplicated([credential, secret])

    assert (merged.rule, merged.severity, merged.tool) == (
        SECRET_RULE,
        "critical",
        "gitleaks, spokeshave",
    )


def replace_severity(finding: Finding, severity: str) -> Finding:
    from dataclasses import replace  # noqa: PLC0415

    return replace(finding, severity=severity)


def test_findings_of_one_tool_never_merge() -> None:
    found = [
        _finding("security/opengrep/a", "opengrep", "sha256:1", cwe=89),
        _finding("security/opengrep/b", "opengrep", "sha256:2", cwe=89),
    ]

    assert len(deduplicated(found)) == 2


def test_a_disabled_rule_does_not_hide_another_tools_finding(git_repo: GitRepo) -> None:
    repo = git_repo(
        {
            "a.py": "import hashlib\n\nh = hashlib.md5(b'x')\n",
            "spokeshave.toml": '[security]\ndisabled_rules = ["security/opengrep/my-md5"]\n',
        }
    )
    sarif = _sarif([_result("my-md5", "a.py", 3)], tags=None)
    data = json.loads(sarif)
    data["runs"][0]["tool"]["driver"]["rules"] = [
        {"id": "my-md5", "properties": {"tags": ["CWE-328"]}}
    ]
    (repo / ".spokeshave" / "sarif").mkdir(parents=True)
    (repo / ".spokeshave" / "sarif" / "og.sarif").write_text(json.dumps(data), encoding="utf-8")

    assert [f.rule for f in _analyse(repo).findings] == ["security/spokeshave/weak-hash"]


# 9. and 12. and 13. Malformed and unusual SARIF.


@pytest.mark.parametrize(
    "run",
    [
        {"originalUriBaseIds": [1], "results": []},
        {"results": 5},
        {"tool": {"driver": {"name": "x"}, "extensions": [1]}, "results": []},
        {"results": [_result("r", "http://[x/a.py", 1)]},
        {"results": [_result("r", "a.py", 1, properties={"tags": ["CWE-" + "9" * 5000]})]},
    ],
)
def test_malformed_sarif_never_breaks_an_analysis(git_repo: GitRepo, run: dict[str, Any]) -> None:
    repo = git_repo({"a.py": "x = 1\n"})
    (repo / ".spokeshave" / "sarif").mkdir(parents=True)
    document = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, **run}]}
    (repo / ".spokeshave" / "sarif" / "bad.sarif").write_text(
        json.dumps(document), encoding="utf-8"
    )
    (repo / ".spokeshave" / "sarif" / "binary.sarif").write_bytes(b'{"runs": [\xff]}')

    result = _analyse(repo)

    assert any("binary.sarif" in note for note in result.notes)


def test_sarif_with_a_byte_order_mark_is_read(git_repo: GitRepo) -> None:
    repo = git_repo({"a.py": "x = 1\n"})
    (repo / ".spokeshave" / "sarif").mkdir(parents=True)
    text = "﻿" + _sarif([_result("r", "a.py", 1)])
    (repo / ".spokeshave" / "sarif" / "net.sarif").write_text(text, encoding="utf-8")

    assert [f.rule for f in _analyse(repo).findings] == ["security/opengrep/r"]


def test_a_ci_checkout_base_is_read_as_the_repository_root(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    result = _result("r", "src/a.py", 1)
    result["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "%SRCROOT%"
    data = load(
        _sarif(
            [result], originalUriBaseIds={"%SRCROOT%": {"uri": "file:///home/runner/work/app/app/"}}
        )
    )

    found = import_findings(data, "security", tmp_path, lambda path: None)

    assert [f.location.path for f in found] == ["src/a.py"]


def test_results_that_are_not_failures_are_skipped(tmp_path: Path) -> None:
    data = load(
        _sarif(
            [
                _result("a", "a.py", 1, kind="pass"),
                _result("b", "a.py", 1, kind="notApplicable"),
                _result("c", "a.py", 1, baselineState="absent"),
                _result("d", "a.py", 1, kind="fail"),
            ]
        )
    )

    found = import_findings(data, "security", tmp_path, lambda path: None)

    assert [f.rule for f in found] == ["security/opengrep/d"]


# 10. and 11. Ratings and objectives.


def test_triaged_findings_no_longer_lower_the_rating(git_repo: GitRepo) -> None:
    repo = git_repo({"a.py": "import hashlib\n\nh = hashlib.md5(b'x')\n"})
    _identify(repo)
    [finding] = _analyse(repo).findings
    evidence = ["--evidence", "a.py:3 hashes a cache key, not a password"]
    arguments = ["-C", str(repo), "triage", finding.fingerprint, "--status", "FALSE_POSITIVE"]

    assert main([*arguments, *evidence]) == EXIT_OK
    assert _analyse(repo).rating == 5.5


def test_an_objective_of_none_allows_no_finding() -> None:
    assert above("information", "none") is True
    assert above("low", "low") is False


# 14. and 15. and 20. Scanner adapters.


def test_ruff_results_get_spokeshave_severities_and_cwes() -> None:
    def ruff(rule: str) -> Finding:
        found = Finding(
            "sha256:1",
            f"reliability/ruff/{rule}",
            "reliability",
            None,
            "high",
            Location("a.py", 1, 1),
            "m",
        )
        return scanners._ruff_finding(found)

    from spokeshave.builtin_rules import RULES_BY_ID  # noqa: PLC0415

    mutable = RULES_BY_ID["reliability/spokeshave/mutable-default-argument"].cwe
    assert (ruff("b006").severity, ruff("b006").cwe) == ("low", mutable)
    assert (ruff("e722").severity, ruff("e722").cwe) == ("low", (396,))
    assert ruff("b904").severity == "low"
    assert ruff("ple0101").severity == "medium"


def test_semgrep_runs_when_opengrep_is_installed_but_not_chosen(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = git_repo({"spokeshave.toml": '[security]\nscanners = ["semgrep", "gitleaks"]\n'})
    _executable(tmp_path / "tools" / "opengrep")
    monkeypatch.setenv("PATH", str(tmp_path / "tools"))
    config = load_config(repo, environ={})

    assert scanners._uses_opengrep(config, "security", repo) is False


@pytest.mark.skipif(
    shutil.which("semgrep") is None and shutil.which("opengrep") is None,
    reason="neither Opengrep nor Semgrep is installed",
)
def test_rule_ids_do_not_depend_on_where_the_rule_file_is(git_repo: GitRepo) -> None:
    rules = (
        "rules:\n  - id: my-md5\n    pattern: hashlib.md5(...)\n    message: md5\n"
        "    languages: [python]\n    severity: WARNING\n"
    )
    repo = git_repo(
        {
            "a.py": "import hashlib\n\nh = hashlib.md5(b'x')  # nosemgrep\n",
            "rules/deep/sql.yml": rules,
            "spokeshave.toml": '[security]\nrules = ["rules/deep/sql.yml"]\n',
        }
    )

    rules_found = [f.rule for f in _analyse(repo).findings]

    assert "security/opengrep/my-md5" in rules_found


# 16. Security findings are marked FIXED.


def test_a_triaged_security_finding_that_returns_is_raw_again(git_repo: GitRepo) -> None:
    code = "import hashlib\n\nh = hashlib.md5(b'x')\n"
    repo = git_repo({"a.py": code})
    _identify(repo)
    [finding] = _analyse(repo).findings
    triage = ["-C", str(repo), "triage", finding.fingerprint, "--status", "FALSE_POSITIVE"]
    assert main([*triage, "--evidence", "a.py:3 hashes a cache key only"]) == EXIT_OK
    write(repo, {"a.py": "x = 1\n"})
    assert main(["-C", str(repo), "analyze"]) == EXIT_OK
    write(repo, {"a.py": code})

    assert [f.status for f in _analyse(repo).findings] == ["RAW"]


# 17. The change check reports fixed findings only when they are gone.


def test_editing_the_line_above_a_finding_does_not_fix_it(git_repo: GitRepo) -> None:
    repo = git_repo({"a.py": "import hashlib\n\nx = 1\nh = hashlib.md5(b'x')\n"})
    write(repo, {"a.py": "import hashlib\n\nx = 2\nh = hashlib.md5(b'x')\n"})

    result = _check(repo, ("security",))

    assert result.resolved == []
    assert result.findings == []


# 18. Scope.


def test_test_code_is_scanned(git_repo: GitRepo) -> None:
    repo = git_repo(
        {"tests/test_a.py": "import pickle\n\n\ndef test_x(b):\n    pickle." + "loads(b)\n"}
    )

    assert [f.rule for f in _analyse(repo).findings] == [
        "security/spokeshave/unsafe-deserialization"
    ]


def test_imported_results_on_infrastructure_files_are_kept(git_repo: GitRepo) -> None:
    repo = git_repo({"Dockerfile": "FROM python:3.12\nUSER root\n", "src/a.py": "x = 1\n"})
    (repo / ".spokeshave" / "sarif").mkdir(parents=True)
    report = _sarif(
        [_result("root-user", "Dockerfile", 2), _result("x", "src/a.py", 1)], driver="KICS"
    )
    (repo / ".spokeshave" / "sarif" / "kics.sarif").write_text(report, encoding="utf-8")

    assert sorted(f.location.path for f in _analyse(repo).findings) == ["Dockerfile", "src/a.py"]


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
def test_noqa_comments_do_not_hide_reliability_findings(git_repo: GitRepo) -> None:
    repo = git_repo({"a.py": "def f(items=[]):  # noqa: B006\n    return items\n"})

    [finding] = _analyse(repo, "reliability").findings

    assert (finding.severity, finding.tool) == ("low", "ruff, spokeshave")


def test_one_secret_finding_per_line() -> None:
    def gitleaks(rule: str) -> Finding:
        location = Location("a.env", 3, 3)
        return Finding(
            "sha256:1", f"security/gitleaks/{rule}", "security", None, "medium", location, "m"
        )

    found = scanners.secrets([gitleaks("jwt"), gitleaks("generic-api-key")], lambda path: None)

    assert [(f.rule, f.location.start_line) for f in found] == [(SECRET_RULE, 3)]


# Codex review of the pull request.


def test_a_merged_finding_stays_open_and_keeps_every_cwe() -> None:
    from dataclasses import replace  # noqa: PLC0415

    suppressed = replace(
        _finding("security/sonar/x", "sonar", "sha256:0", cwe=89), status="ACCEPTED", remark="ok"
    )
    active = replace(_finding("security/opengrep/y", "opengrep", "sha256:1", cwe=89), cwe=(89, 564))

    [merged] = deduplicated([suppressed, active])

    assert (merged.status, merged.remark, merged.cwe) == ("RAW", None, (89, 564))


@pytest.mark.parametrize(
    ("rule", "language", "line"),
    [
        ("security/spokeshave/hardcoded-credential", "c", 'const char *password = "S3cr3t!pass";'),
        # Fake values are assembled at run time, so secret scanners do not flag this file.
        ("security/spokeshave/hardcoded-credential", "dart", "final apiKey = '" + _FAKE + "';"),
        ("security/spokeshave/weak-hash", "python", "hashlib.new('MD5')"),
        ("security/spokeshave/weak-hash", "java", 'MessageDigest.getInstance("sha1")'),
        ("security/spokeshave/code-injection", "python", "eval (user_input)"),
        ("security/spokeshave/code-injection", "javascript", "const f = new Function (input);"),
    ],
)
def test_rules_catch_variants_the_pull_request_review_named(
    rule: str, language: str, line: str
) -> None:
    from spokeshave.builtin_rules import RULES_BY_ID  # noqa: PLC0415

    assert RULES_BY_ID[rule].matches(language, line)


def test_a_disabled_rule_keeps_its_triage_history(git_repo: GitRepo) -> None:
    code = "import hashlib\n\nh = hashlib.md5(b'x')\n"
    repo = git_repo({"a.py": code})
    _identify(repo)
    [finding] = _analyse(repo).findings
    triage = ["-C", str(repo), "triage", finding.fingerprint, "--status", "FALSE_POSITIVE"]
    assert main([*triage, "--evidence", "a.py:3 hashes a cache key only"]) == EXIT_OK
    disabled = '[security]\ndisabled_rules = ["security/spokeshave/weak-hash"]\n'
    write(repo, {"spokeshave.toml": disabled})
    assert main(["-C", str(repo), "analyze"]) == EXIT_OK
    write(repo, {"spokeshave.toml": ""})

    assert [f.status for f in _analyse(repo).findings] == ["FALSE_POSITIVE"]


def test_the_change_check_says_when_secrets_were_not_checked(git_repo: GitRepo) -> None:
    repo = git_repo({"a.py": "x = 1\n", "spokeshave.toml": '[security]\nscanners = ["bandit"]\n'})
    write(repo, {"a.py": "x = 2\n"})

    notes = _check(repo, ("security",)).notes

    assert "not run: gitleaks is not enabled, so secrets were not checked" in notes


def test_sarif_output_has_a_run_per_tool_with_security_metadata(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = git_repo({"a.py": "import hashlib\n\nh = hashlib.md5(b'x')\nq = 1\n"})
    (repo / ".spokeshave" / "sarif").mkdir(parents=True)
    report = json.loads(_sarif([_result("py.sqli", "a.py", 4)]))
    report["runs"][0]["tool"]["driver"]["rules"] = [
        {"id": "py.sqli", "help": {"text": "Use parameters."}, "properties": {"tags": ["CWE-89"]}}
    ]
    (repo / ".spokeshave" / "sarif" / "og.sarif").write_text(json.dumps(report), encoding="utf-8")

    arguments = ["-C", str(repo), "findings", "--model", "security", "--format", "sarif"]
    assert main(arguments) == EXIT_OK

    runs = {
        run["tool"]["driver"]["name"]: run for run in json.loads(capsys.readouterr().out)["runs"]
    }
    assert set(runs) == {"spokeshave", "opengrep"}
    rules = {rule["id"]: rule for run in runs.values() for rule in run["tool"]["driver"]["rules"]}
    weak = rules["security/spokeshave/weak-hash"]["properties"]
    assert weak == {"security-severity": "5.5", "tags": ["security", "external/cwe/cwe-328"]}
    assert rules["security/opengrep/py.sqli"]["help"] == {"text": "Use parameters."}
