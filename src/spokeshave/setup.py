"""``spokeshave init`` and ``spokeshave doctor`` (SPEC §13)."""

from __future__ import annotations

import platform
from collections import Counter
from importlib.metadata import version
from pathlib import Path

from spokeshave import __version__, git
from spokeshave.analysis import scope_rules
from spokeshave.config import Config
from spokeshave.model import load_model
from spokeshave.scope import ScopeRules, classify

GITIGNORE_ENTRIES = (
    ".spokeshave/reports/",
    ".spokeshave/handovers/",
    ".spokeshave/cache/",
    ".spokeshave/sarif/",
)
GITATTRIBUTES_ENTRY = ".spokeshave/triage.jsonl merge=union"
CONFIG_TEMPLATE = """\
# Spokeshave configuration. Every key is optional; see docs/SPEC.md §14 for all of them.
# https://github.com/WouterStemgee/spokeshave

[project]
base = "{base}"                # base branch for change checks; empty: detect

[scope]
exclude = []                   # gitignore-style globs to leave out entirely
test = []                      # extra test-code patterns
generated = []                 # extra generated-code patterns

[objectives]
maintainability = 3.5
"""


AGENTS_MD_MARKER = "<!-- spokeshave -->"
AGENTS_MD_SECTION = f"""
{AGENTS_MD_MARKER}
## Code quality (Spokeshave)

- Keep units short and focused, branching shallow, parameter lists small, and code in one place.
- Before reporting a change done, run `spokeshave check` and resolve what your change introduced or
  worsened in production code. If you keep something, say what and why.
- Never split code arbitrarily, suppress rules or weaken tests to make a finding disappear.
"""


def add_agent_instructions(repo: Path) -> str:
    """Append Spokeshave's standing instructions to AGENTS.md (or CLAUDE.md), once."""
    target = repo / "AGENTS.md"
    if not target.exists() and (repo / "CLAUDE.md").exists():
        target = repo / "CLAUDE.md"
    existing = target.read_text(encoding="utf-8") if target.exists() else ""
    if AGENTS_MD_MARKER in existing:
        return f"{target.name} already has Spokeshave's instructions"
    separator = "" if not existing or existing.endswith("\n") else "\n"
    target.write_text(existing + separator + AGENTS_MD_SECTION, encoding="utf-8")
    return f"added Spokeshave's instructions to {target.name}"


def initialise(repo: Path) -> list[str]:
    """Write ``spokeshave.toml`` (never overwriting) and ignore local state in ``.gitignore``."""
    messages = []
    config = repo / "spokeshave.toml"
    if config.exists():
        messages.append("spokeshave.toml already exists; left unchanged")
    else:
        base = git.resolve_base_ref(repo, None) or ""
        config.write_text(CONFIG_TEMPLATE.format(base=base), encoding="utf-8")
        messages.append(f"wrote spokeshave.toml (base branch: {base or 'detect'})")
    added = _ignore_local_state(repo / ".gitignore")
    if _mark_union_merge(repo / ".gitattributes"):
        messages.append("marked the triage ledger merge=union in .gitattributes")
    messages.append(
        f"added {', '.join(added)} to .gitignore"
        if added
        else ".gitignore already ignores local state"
    )
    return messages


def _ignore_local_state(gitignore: Path) -> list[str]:
    existing = gitignore.read_text(encoding="utf-8").splitlines() if gitignore.exists() else []
    missing = [entry for entry in GITIGNORE_ENTRIES if entry not in existing]
    if missing:
        prefix = "" if not existing or existing[-1] == "" else "\n"
        block = prefix + "# Spokeshave local state\n" + "\n".join(missing) + "\n"
        with gitignore.open("a", encoding="utf-8") as handle:
            handle.write(block)
    return missing


def _mark_union_merge(gitattributes: Path) -> bool:
    existing = gitattributes.read_text(encoding="utf-8") if gitattributes.exists() else ""
    if GITATTRIBUTES_ENTRY in existing.splitlines():
        return False
    separator = "" if not existing or existing.endswith("\n") else "\n"
    gitattributes.write_text(f"{existing}{separator}{GITATTRIBUTES_ENTRY}\n", encoding="utf-8")
    return True


def diagnose(repo: Path, config: Config) -> list[str]:
    """Describe what Spokeshave sees and can do in this repository."""
    base_ref = git.resolve_base_ref(repo, config.get("project", "base") or None)
    model = load_model(str(config.get("model", "name")), config.get("model", "thresholds") or None)
    versions = f"Python {platform.python_version()}, lizard {version('lizard')}"
    source = config.source.name if config.source else "defaults (no spokeshave.toml)"
    lines = [
        f"spokeshave {__version__} ({versions})",
        f"repository: {repo}",
        f"configuration: {source}",
        f"base branch: {base_ref or 'none found'}",
        f"model: {model.label}",
        f"network: {'enabled' if config.get('network', 'enabled') else 'disabled'}",
        "",
        "files by category:",
    ]
    lines += [f"  {name:<11} {count}" for name, count in _categories(repo, scope_rules(config))]
    lines += ["", "capabilities:", "  maintainability  available"]
    lines += [
        f"  {name:<16} arrives in a later release"
        for name in ("architecture", "security", "reliability", "open-source")
    ]
    return lines


def _categories(repo: Path, rules: ScopeRules) -> list[tuple[str, int]]:
    counts: Counter[str] = Counter()
    for path in git.list_files(repo):
        file = repo / path
        head = file.read_bytes()[:4096] if file.is_file() else b""
        classified = classify(path, head, rules)
        language = f" ({classified.language.name})" if classified.language else ""
        counts[f"{classified.category.value}{language}"] += 1
    return sorted(counts.items())
