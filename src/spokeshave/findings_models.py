"""The findings-based models of a repository: security and reliability (SPEC §9.3, §9.4).

Findings come from three sources: Spokeshave's built-in rules, the installed scanners, and SARIF
files the user imported (`spokeshave import-sarif`, or placed in `.spokeshave/sarif/`). Each source
keeps to the model's scope (SPEC §6.3): rules and scanners read production and test code, plus
`include` globs; imported results may also point at other files git knows (Dockerfiles,
infrastructure code); secrets are looked for in every file git knows. `exclude` globs always
apply. Findings are then filtered by the enabled and disabled rules, deduplicated across tools,
and given their triage status before the model is rated.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from spokeshave import builtin_rules, manual, scanners, triage
from spokeshave.analysis import Snapshot
from spokeshave.builtin_rules import SourceFile
from spokeshave.config import Config
from spokeshave.deadlines import Deadline, deadlines
from spokeshave.findings import Finding
from spokeshave.globs import matches_any
from spokeshave.sarif import SarifError, import_findings, read, sanitized
from spokeshave.scope import Category
from spokeshave.security import (
    FINDINGS_MODELS,
    SECRET_RULE,
    SECRET_RULES,
    deduplicated,
    masked,
    rating,
)
from spokeshave.security_models import categories_of, categorize, scored, source_of

if TYPE_CHECKING:
    from spokeshave.change import Change

SARIF_DIRECTORY = Path(".spokeshave") / "sarif"
CODE = (Category.PRODUCTION, Category.TEST)


@dataclass
class ModelFindings:
    """One findings-based model's findings, its rating, notes on what did not run, and the rule
    ID prefixes it analysed (whose triaged findings are `FIXED` when gone)."""

    model: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    scanners: list[str] = field(default_factory=list)
    analysed: list[str] = field(default_factory=list)
    model_name: str = ""  # the security or reliability model that categorises the findings
    model_source: str = ""  # where its CWE mapping comes from (SPEC §9.3.2)
    categories: dict[str, str] = field(default_factory=dict)
    deadlines: list[Deadline] = field(default_factory=list)  # security only (SPEC §9.3.5)

    @property
    def rating(self) -> float:
        return rating(self.findings)


def in_scope(
    snapshot: Snapshot, config: Config, model: str, path: str, *, any_file: bool = False
) -> bool:
    """Whether a file belongs to a model's scope (SPEC §6.3, §9.3.1): code (production and
    test), or with `any_file` also files that are not code, plus `include`, minus `exclude`."""
    item = snapshot.files.get(path)
    if item is None or matches_any(path, tuple(config.get(model, "exclude"))):
        return False
    categories = (*CODE, Category.NON_CODE) if any_file else CODE
    return item.file.category in categories or matches_any(
        path, tuple(config.get(model, "include"))
    )


def secret_scope(snapshot: Snapshot, config: Config, path: str) -> bool:
    """Secrets are looked for in every file git knows, minus `security.exclude`."""
    excluded = matches_any(path, tuple(config.get("security", "exclude")))
    return path in snapshot.files and not excluded


def source_files(snapshot: Snapshot, config: Config, model: str) -> list[SourceFile]:
    """The code files a model's built-in rules read."""
    return [
        SourceFile(item.path, item.file.language.name, item.lines, item.facts.code_lines)
        for item in snapshot.files.values()
        if item.facts is not None
        and item.file.language is not None
        and in_scope(snapshot, config, model, item.path)
    ]


def lines_reader(snapshot: Snapshot, repo: Path) -> scanners.LinesOf:
    """Lines of a file for fingerprints: the analysed text, else the file on disk."""

    def lines_of(path: str) -> Sequence[str] | None:
        item = snapshot.files.get(path)
        if item is not None and item.lines:
            return item.lines
        try:
            return (repo / path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None

    return lines_of


def analyse(
    repo: Path, config: Config, snapshot: Snapshot, model: str, *, run_scanners: bool = True
) -> ModelFindings:
    """Every finding of a findings-based model in the working tree, with triage applied."""
    if model not in FINDINGS_MODELS:
        raise ValueError(f"not a findings-based model: {model}")
    result = ModelFindings(model, analysed=[f"{model}/spokeshave/"])
    disabled = frozenset(config.get(model, "disabled_rules"))
    found = builtin_rules.scan(source_files(snapshot, config, model), model, disabled)
    lines_of = lines_reader(snapshot, repo)
    if run_scanners:
        code = tuple(path for path in snapshot.files if in_scope(snapshot, config, model, path))
        everything = tuple(path for path in snapshot.files if secret_scope(snapshot, config, path))
        target = scanners.Target(repo, code, lines_of, secret_paths=everything)
        scanned = scanners.scan(target, config, model)
        found += scanned.findings
        result.notes += scanned.notes
        result.scanners = scanned.ran
        result.analysed += [
            SECRET_RULE if name == "gitleaks" else f"{model}/{_engine(name)}/"
            for name in scanned.ran
        ]
    imported, notes = imported_findings(repo, model, lines_of)
    found += [finding for finding in imported if _imported_in_scope(snapshot, config, finding)]
    result.notes += notes
    # Manual findings are a reviewer's own: never merged with a tool's, never switched off.
    selected = deduplicated(enabled(config, model, found)) + manual.findings(
        manual.read(repo), model, lines_of
    )
    result.analysed.append(f"{model}/manual")
    ordered = sorted(
        selected,
        key=lambda finding: (finding.location.path, finding.location.start_line, finding.rule),
    )
    result.findings = triage.apply(_classified(ordered, config, model), triage.read(repo))
    if model == "security":
        result.deadlines = deadlines(repo, result.findings, config.get("security", "sla_days"))
    result.model_name = str(config.get(model, "model"))
    result.model_source = source_of(result.model_name)
    result.categories = categories_of(result.model_name)
    return result


def _imported_in_scope(snapshot: Snapshot, config: Config, finding: Finding) -> bool:
    path = finding.location.path
    if finding.rule == SECRET_RULE:
        return secret_scope(snapshot, config, path)
    return in_scope(snapshot, config, finding.model, path, any_file=True)


def _engine(scanner: str) -> str:
    return "opengrep" if scanner == "semgrep" else scanner


def enabled(config: Config, model: str, found: list[Finding]) -> list[Finding]:
    """Findings of the enabled rules; filtered before deduplication, so a disabled rule never
    takes another tool's finding with it. An entry ending in `/` names every rule under it
    (`security/spokeshave-open-source/` for every advisory)."""
    allowed = list(config.get(model, "enabled_rules"))
    disabled = list(config.get(model, "disabled_rules"))
    return [
        finding
        for finding in found
        if not _listed(finding.rule, disabled) and (not allowed or _listed(finding.rule, allowed))
    ]


def _listed(rule: str, entries: list[str]) -> bool:
    """Whether a rule is listed, by its ID or a family ending in `/`; case is ignored, since
    advisory IDs appear in either case."""
    folded = rule.casefold()
    return any(
        folded == entry.casefold() or (entry.endswith("/") and folded.startswith(entry.casefold()))
        for entry in entries
    )


def imported_findings(
    repo: Path, model: str, lines_of: scanners.LinesOf
) -> tuple[list[Finding], list[str]]:
    """Findings from SARIF files in `.spokeshave/sarif/<model>/` (security also reads the
    directory itself). Gitleaks results become `security/secret` findings."""
    directory = repo / SARIF_DIRECTORY
    if not _safe_directory(repo, directory) or not _safe_directory(repo, directory / model):
        return [], [f"skipped {SARIF_DIRECTORY.as_posix()}: a symbolic link"]
    files = sorted((directory / model).glob("*.sarif"))
    if model == "security":
        files = sorted(directory.glob("*.sarif")) + files
    found: list[Finding] = []
    notes: list[str] = []
    for file in files:
        if file.is_symlink():
            notes.append(f"skipped {file.name}: a symbolic link")
            continue
        try:
            results = import_findings(read(file), model, repo, lines_of, notes=notes)
        except (OSError, SarifError, ValueError, TypeError, AttributeError) as error:
            notes.append(f"skipped {file.name}: {type(error).__name__}")
            continue
        found += [finding for finding in results if finding.tool != "gitleaks"]
        if model == "security":
            secrets = [finding for finding in results if finding.tool == "gitleaks"]
            found += scanners.secrets(secrets, lines_of)
    return found, notes


def _safe_directory(repo: Path, directory: Path) -> bool:
    """No symbolic link on the way from the repository to a directory that may not exist yet."""
    current = repo
    for part in directory.relative_to(repo).parts:
        current = current / part
        if current.is_symlink():
            return False
    return not current.exists() or _within(current, repo)


def _within(path: Path, repo: Path) -> bool:
    try:
        path.resolve().relative_to(repo.resolve())
    except ValueError:
        return False
    return True


def store_sarif(repo: Path, source: Path, model: str) -> Path:
    """Store an import in `.spokeshave/sarif/<model>/`: only what Spokeshave reads, so no source
    code or secret it may quote; never through a symbolic link."""
    data = sanitized(read(source))
    directory = repo / SARIF_DIRECTORY / model
    if not _safe_directory(repo, directory):
        raise SarifError(f"{SARIF_DIRECTORY.as_posix()}/{model} passes a symbolic link")
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / (source.stem + ".sarif")
    if target.is_symlink() or not _safe_directory(repo, directory):
        raise SarifError(f"{target.relative_to(repo).as_posix()} is a symbolic link")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return target


def change_findings(  # noqa: PLR0913 - the change, both versions and the model
    repo: Path,
    config: Config,
    change: Change,
    sides: tuple[Snapshot, Snapshot],
    *,
    model: str,
    secrets: bool = True,
    content_of: Callable[[str], bytes | None] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Findings of a model that a change introduced on its changed lines, and those it removed
    (SPEC §11.3). The built-in rules run on both versions of the changed files; renamed files are
    compared under their new path. Secrets are looked for in the working side of the changed files
    (`content_of`: the staged or committed version) and in the change's commits.

    A finding counts as introduced when its line changed and no finding of the same rule sits on
    an identical line in the base version; as fixed when no finding of its rule sits on an
    identical line in the working version."""
    base, work = sides
    disabled = frozenset(config.get(model, "disabled_rules"))
    kept = {
        item.path: item.base_path or item.path for item in change.files if item.status != "deleted"
    }
    work_files = _changed_files(work, config, model, kept, use_base=False)
    base_files = _changed_files(base, config, model, kept, use_base=True)
    work_found = builtin_rules.scan(work_files, model, disabled)
    base_found = builtin_rules.scan(base_files, model, disabled)
    work_lines: dict[str, Sequence[str]] = {source.path: source.lines for source in work_files}
    base_lines: dict[str, Sequence[str]] = {source.path: source.lines for source in base_files}
    committed: list[Finding] = []
    if model == "security" and secrets:
        lines_of = _content_lines(content_of) if content_of else lines_reader(work, repo)
        paths = tuple(path for path in kept if secret_scope(work, config, path))
        target = scanners.Target(repo, paths, lines_of, content_of=content_of)
        work_found += scanners.secrets_in(target, config)
        work_lines.update({path: lines_of(path) or () for path in paths if path not in work_lines})
        if change.base:
            commits = (change.base, change.head or "HEAD")
            committed = scanners.change_secrets(repo, config, commits, lines_of)
    before = Counter(_line_key(finding, base_lines) for finding in base_found)
    after = Counter(_line_key(finding, work_lines) for finding in work_found)
    introduced = [
        replace(finding, change="introduced")
        for finding in deduplicated(enabled(config, model, work_found))
        if change.touches(
            finding.location.path, finding.location.start_line, finding.location.end_line
        )
        and _line_key(finding, work_lines) not in before
    ]
    seen = {finding.fingerprint for finding in introduced}
    introduced += [
        replace(finding, change="introduced")
        for finding in deduplicated(enabled(config, model, committed))
        if finding.fingerprint not in seen
    ]
    fixed = [
        replace(finding, change="fixed")
        for finding in deduplicated(enabled(config, model, base_found))
        if _line_key(finding, base_lines) not in after
    ]
    return _classified(introduced, config, model), _classified(fixed, config, model)


def _classified(found: list[Finding], config: Config, model: str) -> list[Finding]:
    """Categories from the configured model; for security, the CWE benchmark severity."""
    categorized = categorize(found, str(config.get(model, "model")))
    if model != "security":
        return categorized
    return scored(categorized, str(config.get("project", "deployment")))


def _content_lines(content_of: Callable[[str], bytes | None]) -> scanners.LinesOf:
    def lines_of(path: str) -> Sequence[str] | None:
        content = content_of(path)
        return None if content is None else content.decode("utf-8", "replace").splitlines()

    return lines_of


def _line_key(finding: Finding, lines: Mapping[str, Sequence[str]]) -> tuple[str, str, str]:
    """A finding's rule, path and flagged line (whitespace normalised; masked for secrets)."""
    text = lines.get(finding.location.path, ())
    line = finding.location.start_line
    if finding.rule in SECRET_RULES:
        flagged = masked(text, line)
    else:
        flagged = " ".join(text[line - 1].split()) if 0 < line <= len(text) else ""
    return (finding.rule, finding.location.path, flagged)


def _changed_files(
    snapshot: Snapshot, config: Config, model: str, kept: Mapping[str, str], *, use_base: bool
) -> list[SourceFile]:
    """The changed files of one version, named by their working path."""
    files = []
    for work_path, base_path in kept.items():
        path = base_path if use_base else work_path
        item = snapshot.files.get(path)
        if item is None or item.facts is None or item.file.language is None:
            continue
        if not in_scope(snapshot, config, model, path):
            continue
        files.append(
            SourceFile(work_path, item.file.language.name, item.lines, item.facts.code_lines)
        )
    return files
