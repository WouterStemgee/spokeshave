"""The findings-based models of a repository: security and reliability (SPEC §9.3, §9.4).

Findings come from three sources: Spokeshave's built-in rules, the installed scanners, and SARIF
files the user imported (`spokeshave import-sarif`, or placed in `.spokeshave/sarif/`). They are
limited to the model's scope (production code, plus `include` globs, minus `exclude` globs; secrets
anywhere but in excluded and vendored files), filtered by the enabled and disabled rules, and
deduplicated across tools.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from spokeshave import builtin_rules, scanners
from spokeshave.analysis import Snapshot
from spokeshave.builtin_rules import SourceFile
from spokeshave.config import Config
from spokeshave.findings import Finding
from spokeshave.globs import matches_any
from spokeshave.sarif import SarifError, import_findings, load
from spokeshave.scope import Category
from spokeshave.security import FINDINGS_MODELS, deduplicated, rating

if TYPE_CHECKING:
    from spokeshave.change import Change

SARIF_DIRECTORY = Path(".spokeshave") / "sarif"


@dataclass
class ModelFindings:
    """One findings-based model's findings, its rating and notes on what did not run."""

    model: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    scanners: list[str] = field(default_factory=list)

    @property
    def rating(self) -> float:
        return rating(self.findings)


def in_scope(snapshot: Snapshot, config: Config, model: str, path: str) -> bool:
    """Whether a file belongs to a model's scope (SPEC §9.3.1)."""
    item = snapshot.files.get(path)
    if item is None or item.file.category in (Category.EXCLUDED, Category.VENDORED):
        return False
    if matches_any(path, tuple(config.get(model, "exclude"))):
        return False
    return item.file.category is Category.PRODUCTION or matches_any(
        path, tuple(config.get(model, "include"))
    )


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
    """Every finding of a findings-based model in the working tree."""
    if model not in FINDINGS_MODELS:
        raise ValueError(f"not a findings-based model: {model}")
    result = ModelFindings(model)
    disabled = frozenset(config.get(model, "disabled_rules"))
    found = builtin_rules.scan(source_files(snapshot, config, model), model, disabled)
    lines_of = lines_reader(snapshot, repo)
    if run_scanners:
        paths = tuple(
            path
            for path, item in snapshot.files.items()
            if item.file.category not in (Category.EXCLUDED, Category.VENDORED)
        )
        scanned = scanners.scan(scanners.Target(repo, paths, lines_of), config, model)
        found += scanned.findings
        result.notes += scanned.notes
        result.scanners = scanned.ran
    imported, notes = imported_findings(repo, model, lines_of)
    found += imported
    result.notes += notes
    result.findings = _selected(snapshot, config, model, deduplicated(found))
    return result


def _selected(
    snapshot: Snapshot, config: Config, model: str, found: list[Finding]
) -> list[Finding]:
    enabled = list(config.get(model, "enabled_rules"))
    disabled = set(config.get(model, "disabled_rules"))
    return sorted(
        (
            finding
            for finding in found
            if finding.rule not in disabled
            and (not enabled or finding.rule in enabled)
            and (
                in_scope(snapshot, config, model, finding.location.path)
                or (finding.rule == scanners.SECRET_RULE and _not_excluded(snapshot, finding))
            )
        ),
        key=lambda finding: (finding.location.path, finding.location.start_line, finding.rule),
    )


def _not_excluded(snapshot: Snapshot, finding: Finding) -> bool:
    item = snapshot.files.get(finding.location.path)
    return item is None or item.file.category not in (Category.EXCLUDED, Category.VENDORED)


def imported_findings(
    repo: Path, model: str, lines_of: scanners.LinesOf
) -> tuple[list[Finding], list[str]]:
    """Findings from SARIF files in `.spokeshave/sarif/<model>/` (security also reads the
    directory itself)."""
    directory = repo / SARIF_DIRECTORY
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
            data = load(file.read_text(encoding="utf-8"))
        except (OSError, SarifError) as error:
            notes.append(f"skipped {file.name}: {error}")
            continue
        found += import_findings(data, model, repo, lines_of)
    return found, notes


def store_sarif(repo: Path, source: Path, model: str) -> Path:
    """Copy a SARIF file into `.spokeshave/sarif/<model>/` after checking that it parses."""
    text = source.read_text(encoding="utf-8")
    load(text)
    target_directory = repo / SARIF_DIRECTORY / model
    target_directory.mkdir(parents=True, exist_ok=True)
    target = target_directory / (source.stem + ".sarif")
    target.write_text(text, encoding="utf-8")
    return target


def change_findings(  # noqa: PLR0913 - the change, both versions and the model
    repo: Path,
    config: Config,
    change: Change,
    sides: tuple[Snapshot, Snapshot],
    *,
    model: str,
    secrets: bool = True,
) -> tuple[list[Finding], list[Finding]]:
    """Findings of a model that a change introduced on its changed lines, and those it removed
    (SPEC §11.3). The built-in rules run on both versions of the changed files; renamed files are
    compared under their new path. Secrets are looked for in the changed files and in the
    change's commits."""
    base, work = sides
    disabled = frozenset(config.get(model, "disabled_rules"))
    kept = {
        item.path: item.base_path or item.path for item in change.files if item.status != "deleted"
    }
    work_found = builtin_rules.scan(
        _changed_files(work, config, model, kept, use_base=False), model, disabled
    )
    base_found = builtin_rules.scan(
        _changed_files(base, config, model, kept, use_base=True), model, disabled
    )
    if model == "security" and secrets:
        lines_of = lines_reader(work, repo)
        target = scanners.Target(repo, tuple(kept), lines_of)
        work_found += scanners.secrets_in(target, config)
        if change.base and change.head is None:
            work_found += scanners.change_secrets(repo, config, change.base, lines_of)
    base_prints = {finding.fingerprint for finding in base_found}
    work_prints = {finding.fingerprint for finding in work_found}
    introduced = [
        replace(finding, change="introduced")
        for finding in deduplicated(work_found)
        if finding.fingerprint not in base_prints
        and (
            finding.rule == scanners.SECRET_RULE
            or change.touches(
                finding.location.path, finding.location.start_line, finding.location.end_line
            )
        )
    ]
    fixed = [
        replace(finding, change="fixed")
        for finding in deduplicated(base_found)
        if finding.fingerprint not in work_prints
    ]
    return introduced, fixed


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
