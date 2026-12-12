"""External scanners that read source text without running repository code (SPEC §9.3.1, §9.4).

Each scanner runs only when it is installed, on `PATH` or at a path given in the environment
(`SPOKESHAVE__TOOLS__<NAME>`), and never from inside the repository. Scanners run with their network
features off, on a temporary tree of the files in scope, with Spokeshave's own configuration: the
repository's tool configuration files and inline suppressions (`# nosec`, `# noqa`, `nosemgrep`,
`gitleaks:allow`) are ignored, so a finding is accepted only through triage, with evidence
(SPEC §10.4). Tools that would execute repository-controlled code are never run; import their
SARIF instead.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from spokeshave import git
from spokeshave.builtin_rules import RULES_BY_ID
from spokeshave.config import Config
from spokeshave.findings import Finding, Location
from spokeshave.sarif import SarifError, import_findings, load
from spokeshave.security import SECRET_RULE, Located, fingerprints

TIMEOUT_SECONDS = 300
LinesOf = Callable[[str], Sequence[str] | None]
ContentOf = Callable[[str], bytes | None]
__all__ = ["SECRET_RULE", "ScanResult", "Target", "change_secrets", "scan", "secrets_in"]

# Configuration files through which a repository could silence a scanner; never copied into the
# scanned tree.
_TOOL_CONFIGS = frozenset({".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".bandit"})
# Gitleaks' default rules, and nothing from the repository.
_GITLEAKS_CONFIG = 'title = "spokeshave"\n\n[extend]\nuseDefault = true\n'


@dataclass
class ScanResult:
    """Findings from the scanners that ran, and notes about those that did not."""

    findings: list[Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _tool(config: Config, name: str, repo: Path) -> str | None:
    """An installed scanner: an absolute path to a file outside the repository, or in a place
    the repository's git ignores (a local virtual environment), so that a repository can never
    make Spokeshave run a program it ships (SPEC §16.3)."""
    configured = config.values.get("tools", {}).get(name)
    candidate = configured if isinstance(configured, str) and configured else shutil.which(name)
    if not candidate:
        return None
    path = Path(candidate)
    if not path.is_absolute() or not path.is_file():
        return None
    try:
        inside = path.resolve().relative_to(repo.resolve())
    except ValueError:
        return str(path)
    return str(path) if git.is_ignored(repo, inside.as_posix()) else None


def _enabled(config: Config, model: str, name: str) -> bool:
    chosen = list(config.get(model, "scanners"))
    return not chosen or name in chosen


def _run(arguments: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    environment = {key: value for key, value in os.environ.items() if not _tool_setting(key)}
    environment |= git.OFFLINE  # a scanner that reads git history never fetches either
    return subprocess.run(  # noqa: S603 - fixed arguments, no shell
        arguments,
        cwd=cwd,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


def _tool_setting(name: str) -> bool:
    """Environment variables that would hand a scanner another configuration."""
    return name.startswith(("GITLEAKS_", "SEMGREP_", "OPENGREP_")) and name not in (
        "SEMGREP_SEND_METRICS",
    )


@dataclass(frozen=True)
class Target:
    """What a scanner reads: the repository, the files to scan, how to read their lines, and
    optionally their content (the staged or committed version, instead of the working tree)."""

    repo: Path
    paths: tuple[str, ...]
    lines_of: LinesOf
    content_of: ContentOf | None = None
    secret_paths: tuple[str, ...] = ()  # every file git knows, for the secret scanner


def scan(target: Target, config: Config, model: str) -> ScanResult:
    """Run the installed scanners for a model."""
    result = ScanResult()
    adapters = _SECURITY if model == "security" else _RELIABILITY
    for name, adapter in adapters:
        if not _enabled(config, model, name) or not _applicable(config, model, name):
            continue
        if name == "semgrep" and _uses_opengrep(config, model, target.repo):
            continue  # one engine: Opengrep when it is installed and enabled
        executable = _tool(config, name, target.repo)
        if executable is None:
            if name != "opengrep" or _tool(config, "semgrep", target.repo) is None:
                result.notes.append(f"not run: {name} is not installed")
            continue
        try:
            result.findings += adapter(executable, target, config)
            result.ran.append(name)
        except (OSError, subprocess.SubprocessError, SarifError, ValueError) as error:
            result.notes.append(f"not run: {name} failed: {type(error).__name__}")
    return result


def _uses_opengrep(config: Config, model: str, repo: Path) -> bool:
    return _enabled(config, model, "opengrep") and _tool(config, "opengrep", repo) is not None


def _applicable(config: Config, model: str, name: str) -> bool:
    """Opengrep and Semgrep only run the user's rule files; the built-in rules run in-process."""
    return name not in ("opengrep", "semgrep") or bool(config.get(model, "rules"))


@contextmanager
def _farm(target: Target, *, copy: bool = False) -> Iterator[Path]:
    """A temporary tree of the files to scan, so scanners that walk directories skip what git
    ignores (dependencies, build output) and what the scope leaves out. Files are linked, or
    copied for scanners that do not follow links, or written from `content_of`."""
    with tempfile.TemporaryDirectory(prefix="spokeshave-scan-") as directory:
        root = Path(directory)
        for path in target.paths:
            relative = PurePosixPath(path)
            if relative.is_absolute() or ".." in relative.parts or relative.name in _TOOL_CONFIGS:
                continue
            _place(target, path, root / path, copy=copy)
        yield root


def _place(target: Target, path: str, destination: Path, *, copy: bool) -> None:
    if target.content_of is not None:
        content = target.content_of(path)
        if content is not None:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        return
    source = target.repo / path
    if not source.is_file() or source.is_symlink():
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not copy:
        try:
            destination.symlink_to(source)
        except OSError:  # no symbolic links (for example Windows without the privilege)
            pass
        else:
            return
    shutil.copyfile(source, destination)


def _sarif_output(arguments: list[str], cwd: Path) -> dict[str, Any]:
    completed = _run(arguments, cwd)
    if not completed.stdout.strip():
        raise SarifError(f"no output (exit status {completed.returncode})")
    return load(completed.stdout)


def secret_scanner_note(config: Config, repo: Path) -> str | None:
    """Why secrets are not looked for, or ``None`` when gitleaks runs."""
    if not _enabled(config, "security", "gitleaks"):
        return "not run: gitleaks is not enabled, so secrets were not checked"
    if _tool(config, "gitleaks", repo) is None:
        return "not run: gitleaks is not installed, so secrets were not checked"
    return None


def secrets_in(target: Target, config: Config) -> list[Finding]:
    """Secrets in the given files, when gitleaks is installed and enabled."""
    executable = _tool(config, "gitleaks", target.repo)
    if executable is None or not _enabled(config, "security", "gitleaks") or not target.paths:
        return []
    try:
        return _gitleaks(executable, target, config)
    except (OSError, subprocess.SubprocessError, SarifError, ValueError):
        return []


@contextmanager
def _gitleaks_settings() -> Iterator[list[str]]:
    """Arguments that make gitleaks use its default rules only: no repository configuration,
    no `.gitleaksignore`, no `gitleaks:allow` comments, and secrets redacted."""
    with tempfile.TemporaryDirectory(prefix="spokeshave-gitleaks-") as directory:
        settings = Path(directory) / "gitleaks.toml"
        settings.write_text(_GITLEAKS_CONFIG, encoding="utf-8")
        ignore = Path(directory) / "ignore"
        ignore.mkdir()
        yield [
            "--config",
            str(settings),
            "--gitleaks-ignore-path",
            str(ignore),
            "--ignore-gitleaks-allow",
            "--redact",
            "--no-banner",
            "--exit-code",
            "0",
            "--report-format",
            "sarif",
        ]


def _gitleaks(executable: str, target: Target, config: Config) -> list[Finding]:
    del config
    if target.secret_paths:
        target = replace(target, paths=target.secret_paths)
    with _farm(target) as root, _gitleaks_settings() as settings:
        arguments = [executable, "dir", str(root), "--follow-symlinks", *settings]
        data = _sarif_output([*arguments, "--report-path", "-"], root)
        found = import_findings(data, "security", root, target.lines_of)
    return secrets(found, target.lines_of)


def secrets(found: list[Finding], lines_of: LinesOf) -> list[Finding]:
    """Gitleaks results as `security/secret` findings: critical, never showing the secret, and
    one per line however many gitleaks rules match it."""
    lines: dict[tuple[str, int], Finding] = {}
    for finding in sorted(found, key=lambda item: item.rule):
        lines.setdefault((finding.location.path, finding.location.start_line), finding)
    found = list(lines.values())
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
            status="RAW",
            remark=None,
            location=Location(
                finding.location.path, finding.location.start_line, finding.location.start_line
            ),
        )
        for finding, digest in zip(found, prints, strict=True)
    ]


def _opengrep(
    executable: str, target: Target, config: Config, *, model: str = "security"
) -> list[Finding]:
    """The user's rule files, copied into a directory of their own so rule IDs do not depend on
    where the files are; local files only, so no rule set is fetched from the network."""
    with tempfile.TemporaryDirectory(prefix="spokeshave-rules-") as rules_directory:
        rules = Path(rules_directory)
        arguments = [executable, "scan", "--sarif", "--quiet", "--metrics=off"]
        arguments += ["--disable-version-check", "--disable-nosem"]
        for index, rule in enumerate(str(item) for item in config.get(model, "rules")):
            source = target.repo / rule
            if not source.is_file():
                raise ValueError(f"{model}.rules[{index}]: not a file in the repository")
            copied = f"{index}-{source.name}"
            shutil.copyfile(source, rules / copied)
            arguments += ["--config", copied]
        with _farm(target, copy=True) as root:
            (root / ".semgrepignore").write_text("", encoding="utf-8")  # nothing beyond the scope
            data = _sarif_output([*arguments, str(root)], rules)
            return import_findings(data, model, root, target.lines_of)


def _bandit(executable: str, target: Target, config: Config) -> list[Finding]:
    del config
    python = replace(target, paths=tuple(p for p in target.paths if p.endswith(".py")))
    with _farm(python) as root:
        arguments = [executable, "-r", str(root), "-f", "json", "-q", "--exit-zero"]
        completed = _run([*arguments, "--ignore-nosec"], root)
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


# Ruff reports every result as an error; Spokeshave rates lint by what it means. Rules not listed
# are low; listed rules carry the CWE of the matching built-in rule, so the two merge.
_RUFF_RULES: dict[str, tuple[str, tuple[int, ...]]] = {
    "b006": ("low", RULES_BY_ID["reliability/spokeshave/mutable-default-argument"].cwe),
    "e722": ("low", RULES_BY_ID["reliability/spokeshave/bare-except"].cwe),
    "b012": ("medium", (584,)),  # return, break or continue inside `finally`
    "b023": ("medium", ()),  # a closure using a loop variable
}


def _ruff(executable: str, target: Target, config: Config) -> list[Finding]:
    del config
    # --isolated ignores the repository's configuration, --ignore-noqa its inline suppressions.
    arguments = [executable, "check", "--isolated", "--ignore-noqa", "--select", "B,PLE,E722"]
    arguments += ["--output-format", "sarif", "--exit-zero", "--no-cache"]
    python = replace(target, paths=tuple(p for p in target.paths if p.endswith((".py", ".pyi"))))
    with _farm(python, copy=True) as root:
        completed = _run([*arguments, str(root)], root)
        found = import_findings(load(completed.stdout), "reliability", root, target.lines_of)
    return [_ruff_finding(finding) for finding in found]


def _ruff_finding(finding: Finding) -> Finding:
    code = finding.rule.rsplit("/", 1)[-1]
    severity, cwe = _RUFF_RULES.get(code, ("medium" if code.startswith("ple") else "low", ()))
    return replace(finding, severity=severity, cwe=cwe)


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


def change_secrets(
    repo: Path, config: Config, commits: tuple[str, str], lines_of: LinesOf
) -> list[Finding]:
    """Secrets in the commits of a change, `base..tip` (SPEC §9.3.1, §11.3)."""
    executable = _tool(config, "gitleaks", repo)
    if executable is None or not _enabled(config, "security", "gitleaks"):
        return []
    base, tip = commits
    with tempfile.TemporaryDirectory(prefix="spokeshave-gitleaks-") as directory:
        report = Path(directory) / "report.sarif"
        with _gitleaks_settings() as settings:
            arguments = [executable, "git", str(repo), f"--log-opts={base}..{tip}", *settings]
            _run([*arguments, "--report-path", str(report)], Path(directory))
        if not report.is_file():
            return []
        data = load(report.read_text(encoding="utf-8"))
    return secrets(import_findings(data, "security", repo, lines_of), lines_of)
