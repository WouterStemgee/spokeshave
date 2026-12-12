"""Architecture drift in the change check (SPEC §9.2.7, §11.3, §11.4)."""

from __future__ import annotations

from pathlib import Path

from conftest import GitRepo, write
from spokeshave.change import CheckResult, detect_change, run_check
from spokeshave.cli import EXIT_FAIL_ON, EXIT_OK, main
from spokeshave.config import load_config
from spokeshave.model import load_model

CONFIG = '[project]\nsource_roots = ["src"]\n'


def _module(*calls: tuple[str, str]) -> str:
    imports = "".join(f"from {module} import {name}\n" for module, name in calls)
    body = "".join(f"    {name}()\n" for _, name in calls) or "    pass\n"
    return f"{imports}\n\ndef entry():\n{body}"  # never imported under its own name


BASE = {
    "spokeshave.toml": CONFIG,
    "src/api/routes.py": _module(("service.logic", "run")),
    "src/service/logic.py": "def run():\n    return 1\n",
    "src/db/store.py": "def load():\n    return 1\n",
}


def _check(repo: Path) -> CheckResult:
    config = load_config(repo, environ={})
    change = detect_change(repo, "main", staged=False)
    return run_check(repo, config, load_model(), change, models=("architecture",))


def _found(result: CheckResult) -> list[tuple[str, str | None, str]]:
    return [
        (f.rule, f.change, f.message.split(":")[1].split(",")[0].strip()) for f in result.findings
    ]


def test_a_dependency_between_components_that_had_none_is_new(git_repo: GitRepo) -> None:
    repo = git_repo(BASE)
    write(repo, {"src/api/routes.py": _module(("service.logic", "run"), ("db.store", "load"))})

    result = _check(repo)

    assert _found(result) == [
        ("architecture/new-dependency", "introduced", "component src/api on src/db")
    ]
    assert result.findings[0].severity == "information"
    assert result.verdicts[0].model == "architecture"
    assert result.verdicts[0].failed is False


def test_more_references_on_an_existing_component_dependency_are_normal(git_repo: GitRepo) -> None:
    repo = git_repo({**BASE, "src/service/extra.py": "def more():\n    return 2\n"})
    write(repo, {"src/api/routes.py": _module(("service.logic", "run"), ("service.extra", "more"))})
    assert _check(repo).findings == []


def test_a_forbidden_dependency_is_undesirable_and_can_fail_the_check(git_repo: GitRepo) -> None:
    rules = '[architecture]\nrules = [{ from = "^src/api/", to = "^src/db/" }]\n'
    repo = git_repo({**BASE, "spokeshave.toml": CONFIG + rules})
    write(repo, {"src/api/routes.py": _module(("service.logic", "run"), ("db.store", "load"))})

    result = _check(repo)

    assert [(f.rule, f.severity) for f in result.findings] == [
        ("architecture/undesirable-dependency", "medium")
    ]
    assert main(["-C", str(repo), "check", "--models", "architecture"]) == EXIT_OK
    assert (
        main(["-C", str(repo), "check", "--models", "architecture", "--fail-on", "architecture"])
        == EXIT_FAIL_ON
    )


def test_a_dependency_that_closes_a_cycle_is_cyclic(git_repo: GitRepo) -> None:
    repo = git_repo(BASE)
    write(
        repo,
        {
            "src/service/logic.py": _module(("api.routes", "entry")).replace(
                "def entry", "def back"
            )
            + "\n\ndef run():\n    return 1\n"
        },
    )

    assert [rule for rule, _, _ in _found(_check(repo))] == ["architecture/cyclic-dependency"]


def test_reaching_past_a_components_entry_modules_bypasses_its_gateway(git_repo: GitRepo) -> None:
    core = {
        f"src/core/part_{index}.py": f"def part_{index}():\n    return {index}\n"
        for index in range(4)
    }
    facade = _module(*((f"core.part_{index}", f"part_{index}") for index in range(4)))
    users = {
        f"src/user_{index}/use.py": _module(("core.facade", "entry")).replace(
            "def entry", "def use"
        )
        for index in range(5)
    }
    repo = git_repo({**BASE, **core, "src/core/facade.py": facade, **users})
    changed = _module(("core.facade", "entry"), ("core.part_2", "part_2"))
    write(repo, {"src/user_0/use.py": changed.replace("def entry", "def use")})

    assert [rule for rule, _, _ in _found(_check(repo))] == ["architecture/bypassed-gateway"]


def test_removing_a_forbidden_dependency_fixes_it(git_repo: GitRepo) -> None:
    rules = '[architecture]\nrules = [{ from = "^src/api/", to = "^src/db/" }]\n'
    repo = git_repo(
        {
            **BASE,
            "spokeshave.toml": CONFIG + rules,
            "src/api/routes.py": _module(("service.logic", "run"), ("db.store", "load")),
        }
    )
    write(repo, {"src/api/routes.py": _module(("service.logic", "run"))})

    result = _check(repo)

    assert result.findings == []
    assert [(f.rule, f.change) for f in result.resolved] == [
        ("architecture/undesirable-dependency", "fixed")
    ]


def test_moving_dependencies_between_files_of_a_pair_is_not_drift(git_repo: GitRepo) -> None:
    rules = '[architecture]\nrules = [{ from = "^src/api/", to = "^src/db/" }]\n'
    repo = git_repo(
        {
            **BASE,
            "spokeshave.toml": CONFIG + rules,
            "src/api/one.py": _module(("db.store", "load")),
            "src/api/two.py": "x = 1\n",
        }
    )
    write(repo, {"src/api/one.py": "x = 1\n", "src/api/two.py": _module(("db.store", "load"))})
    result = _check(repo)
    assert result.findings == []
    assert result.resolved == []


def test_moving_a_file_into_another_component_is_drift(git_repo: GitRepo) -> None:
    from conftest import git  # noqa: PLC0415

    repo = git_repo({**BASE, "src/service/helper.py": _module(("db.store", "load"))})
    git(repo, "mv", "src/service/helper.py", "src/api/helper.py")

    assert [(rule, change) for rule, change, _ in _found(_check(repo))] == [
        ("architecture/new-dependency", "introduced")
    ]


def test_severity_fail_on_ignores_architecture_findings(git_repo: GitRepo) -> None:
    rules = '[architecture]\nrules = [{ from = "^src/api/", to = "^src/db/" }]\n'
    repo = git_repo({**BASE, "spokeshave.toml": CONFIG + rules})
    write(repo, {"src/api/routes.py": _module(("service.logic", "run"), ("db.store", "load"))})
    arguments = ["-C", str(repo), "check", "--models", "architecture", "--fail-on", "low"]
    assert main(arguments) == EXIT_OK


def test_a_bypassed_gateway_names_the_entry_modules(git_repo: GitRepo) -> None:
    core = {
        f"src/core/part_{index}.py": f"def part_{index}():\n    return {index}\n"
        for index in range(4)
    }
    facade = _module(*((f"core.part_{index}", f"part_{index}") for index in range(4)))
    users = {
        f"src/user_{index}/use.py": _module(("core.facade", "entry")).replace(
            "def entry", "def use"
        )
        for index in range(5)
    }
    repo = git_repo({**BASE, **core, "src/core/facade.py": facade, **users})
    changed = _module(("core.facade", "entry"), ("core.part_2", "part_2"))
    write(repo, {"src/user_0/use.py": changed.replace("def entry", "def use")})
    finding = _check(repo).findings[0]
    assert [location.path for location in finding.related] == ["src/core/facade.py"]
