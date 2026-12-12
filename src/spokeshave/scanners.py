"""External scanners that read source text without running repository code (SPEC §9.3.1, §9.4).

Each scanner runs only when it is installed (on `PATH` or at the path in `[tools]`), with its
network features off, and its results are read as SARIF or JSON. Tools that would execute
repository-controlled code are never run; import their SARIF instead.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from spokeshave.config import Config
from spokeshave.findings import Finding, Location
from spokeshave.sarif import SarifError, import_findings, load
from spokeshave.security import Located, fingerprints

TIMEOUT_SECONDS = 300
SECRET_RULE = "security/secret"
LinesOf = Callable[[str], Sequence[str] | None]


@dataclass
class ScanResult:
    """Findings from the scanners that ran, and notes about those that did not."""

    findings: list[Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _tool(config: Config, name: str) -> str | None:
    configured = config.values.get("tools", {}).get(name)
    if isinstance(configured, str) and configured:
        return configured if Path(configured).is_file() else None
    return shutil.which(name)


def _enabled(config: Config, model: str, name: str) -> bool:
    chosen = list(config.get(model, "scanners"))
    return not chosen or name in chosen


def _run(arguments: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed arguments, no shell
        arguments,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


@dataclass(frozen=True)
class Target:
    """What a scanner reads: the repository, the files to scan and how to read their lines."""

    repo: Path
    paths: tuple[str, ...]
    lines_of: LinesOf


def scan(target: Target, config: Config, model: str) -> ScanResult:
    """Run the installed scanners for a model."""
    result = ScanResult()
    adapters = _SECURITY if model == "security" else _RELIABILITY
    for name, adapter in adapters:
        if not _enabled(config, model, name) or not _applicable(config, model, name):
            continue
        executable = _tool(config, name)
        if name == "semgrep" and _tool(config, "opengrep") is not None:
            continue  # one engine: Opengrep when both are installed
        if executable is None:
            if name != "opengrep" or _tool(config, "semgrep") is None:
                result.notes.append(f"not run: {name} is not installed")
            continue
        try:
            result.findings += adapter(executable, target, config)
            result.ran.append(name)
        except (OSError, subprocess.SubprocessError, SarifError, ValueError) as error:
            result.notes.append(f"not run: {name} failed: {type(error).__name__}")
    return result


def _applicable(config: Config, model: str, name: str) -> bool:
    """Opengrep and Semgrep only run the user's rule files; the built-in rules run in-process."""
    return name not in ("opengrep", "semgrep") or bool(config.get(model, "rules"))


@contextmanager
def _farm(target: Target) -> Iterator[Path]:
    """A temporary tree of links to the files to scan, so scanners that walk directories skip
    what git ignores (dependencies, build output) and what the scope leaves out."""
    with tempfile.TemporaryDirectory(prefix="spokeshave-scan-") as directory:
        root = Path(directory)
        for path in target.paths:
            source, link = target.repo / path, root / path
            if not source.is_file() or source.is_symlink():
                continue
            link.parent.mkdir(parents=True, exist_ok=True)
            try:
                link.symlink_to(source)
            except OSError:  # no symbolic links (for example Windows without the privilege)
                shutil.copyfile(source, link)
        yield root


def _sarif_output(arguments: list[str], repo: Path) -> dict[str, Any]:
    completed = _run(arguments, repo)
    if not completed.stdout.strip():
        raise SarifError(f"no output (exit status {completed.returncode})")
    return load(completed.stdout)


def secrets_in(target: Target, config: Config) -> list[Finding]:
    """Secrets in the given files, when gitleaks is installed and enabled."""
    executable = _tool(config, "gitleaks")
    if executable is None or not _enabled(config, "security", "gitleaks") or not target.paths:
        return []
    try:
        return _gitleaks(executable, target, config)
    except (OSError, subprocess.SubprocessError, SarifError, ValueError):
        return []


def _gitleaks(executable: str, target: Target, config: Config) -> list[Finding]:
    del config
    with _farm(target) as root:
        arguments = [executable, "dir", str(root), "--follow-symlinks", "--report-format", "sarif"]
        arguments += ["--report-path", "-", "--redact", "--no-banner", "--exit-code", "0"]
        data = _sarif_output(arguments, target.repo)
        found = import_findings(data, "security", root, target.lines_of)
    return secrets(found, target.lines_of)


def secrets(found: list[Finding], lines_of: LinesOf) -> list[Finding]:
    """Gitleaks results as `security/secret` findings: critical, never showing the secret."""
    texts = {
        finding.location.path: list(lines_of(finding.location.path) or ()) for finding in found
    }
    prints = fingerprints(
        (Located(SECRET_RULE, f.location.path, f.location.start_line) for f in found), texts
    )
    return [
        replace(
            finding,
            fingerprint=digest,
            rule=SECRET_RULE,
            severity="critical",
            message=f"A secret matching gitleaks rule {finding.rule.rsplit('/', 1)[-1]}.",
            cwe=(798,),
            tool="gitleaks",
            tool_guidance=None,
            location=Location(
                finding.location.path, finding.location.start_line, finding.location.start_line
            ),
        )
        for finding, digest in zip(found, prints, strict=True)
    ]


def _opengrep(
    executable: str, target: Target, config: Config, *, model: str = "security"
) -> list[Finding]:
    rules = [str(item) for item in config.get(model, "rules")]
    arguments = [
        executable,
        "scan",
        "--sarif",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
    ]
    for rule in rules:
        arguments += ["--config", str(target.repo / rule)]
    data = _sarif_output([*arguments, str(target.repo)], target.repo)
    return import_findings(data, model, target.repo, target.lines_of)


def _bandit(executable: str, target: Target, config: Config) -> list[Finding]:
    del config
    python = Target(
        target.repo, tuple(p for p in target.paths if p.endswith(".py")), target.lines_of
    )
    with _farm(python) as root:
        completed = _run([executable, "-r", str(root), "-f", "json", "-q", "--exit-zero"], root)
        report = json.loads(completed.stdout or "{}")
        data = {"version": "2.1.0", "runs": [_bandit_run(report)]}
        return import_findings(data, "security", root, target.lines_of)


_BANDIT_SEVERITY = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _bandit_run(report: dict[str, Any]) -> dict[str, Any]:
    """Bandit's JSON report as a SARIF run."""
    results, rules = [], {}
    for issue in report.get("results") or []:
        rule_id = str(issue.get("test_id") or "bandit")
        cwe = (issue.get("issue_cwe") or {}).get("id")
        rules[rule_id] = {
            "id": rule_id,
            "shortDescription": {"text": str(issue.get("test_name") or rule_id).replace("_", " ")},
            "properties": {"tags": [f"CWE-{cwe}"] if cwe else []},
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": _BANDIT_SEVERITY.get(str(issue.get("issue_severity")), "warning"),
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(issue.get("filename"))},
                            "region": {"startLine": issue.get("line_number") or 1},
                        }
                    }
                ],
            }
        )
    return {
        "tool": {"driver": {"name": "bandit", "rules": list(rules.values())}},
        "results": results,
    }


def _ruff(executable: str, target: Target, config: Config) -> list[Finding]:
    del config
    # --isolated ignores the repository's configuration: Spokeshave's own rule selection.
    arguments = [executable, "check", "--isolated", "--select", "B,PLE", "--output-format", "sarif"]
    completed = _run([*arguments, "--exit-zero", "--no-cache", str(target.repo)], target.repo)
    return import_findings(load(completed.stdout), "reliability", target.repo, target.lines_of)


def _opengrep_reliability(executable: str, target: Target, config: Config) -> list[Finding]:
    return _opengrep(executable, target, config, model="reliability")


Adapter = Callable[[str, Target, Config], list[Finding]]
_SECURITY: tuple[tuple[str, Adapter], ...] = (
    ("gitleaks", _gitleaks),
    ("opengrep", _opengrep),
    ("semgrep", _opengrep),
    ("bandit", _bandit),
)
_RELIABILITY: tuple[tuple[str, Adapter], ...] = (
    ("ruff", _ruff),
    ("opengrep", _opengrep_reliability),
    ("semgrep", _opengrep_reliability),
)


def change_secrets(repo: Path, config: Config, base: str, lines_of: LinesOf) -> list[Finding]:
    """Secrets in the commits between the base revision and `HEAD` (SPEC §9.3.1, §11.3)."""
    executable = _tool(config, "gitleaks")
    if executable is None or not _enabled(config, "security", "gitleaks"):
        return []
    with tempfile.TemporaryDirectory(prefix="spokeshave-gitleaks-") as directory:
        report = Path(directory) / "report.sarif"
        _run(
            [
                executable,
                "git",
                str(repo),
                f"--log-opts={base}..HEAD",
                "--report-format",
                "sarif",
                "--report-path",
                str(report),
                "--redact",
                "--no-banner",
                "--exit-code",
                "0",
            ],
            repo,
        )
        if not report.is_file():
            return []
        data = load(report.read_text(encoding="utf-8"))
    return secrets(import_findings(data, "security", repo, lines_of), lines_of)
