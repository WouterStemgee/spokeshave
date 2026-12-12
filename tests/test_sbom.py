"""SBOM import and export (SPEC §9.5.4)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import GitRepo
from spokeshave import sbom
from spokeshave.cli import EXIT_OK, main
from spokeshave.config import load_config
from spokeshave.model import load_model
from spokeshave.open_source import analyse, settings_of
from spokeshave.system import working_snapshot


@pytest.mark.parametrize(
    ("purl", "parsed"),
    [
        ("pkg:npm/%40scope/ui@1.0.0", ("npm", "@scope/ui", "1.0.0")),
        (
            "pkg:maven/com.google.guava/guava@33.0.0-jre?type=jar",
            ("maven", "com.google.guava:guava", "33.0.0-jre"),
        ),
        (
            "pkg:golang/github.com/spf13/cobra@v1.8.0",
            ("golang", "github.com/spf13/cobra", "v1.8.0"),
        ),
        ("pkg:pypi/requests", ("pypi", "requests", None)),
        ("pkg:npm/@angular/core@16.0.0", ("npm", "@angular/core", "16.0.0")),
        ("pkg:npm/@scope/ui", ("npm", "@scope/ui", None)),
        ("not a purl", None),
    ],
)
def test_package_urls(purl: str, parsed: tuple[str, str, str | None] | None) -> None:
    assert sbom.parse_purl(purl) == parsed


CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {"component": {"bom-ref": "app", "name": "app"}},
    "components": [
        {
            "bom-ref": "pkg:npm/express@4.18.2",
            "purl": "pkg:npm/express@4.18.2",
            "licenses": [{"license": {"id": "MIT"}}],
            "components": [{"bom-ref": "pkg:npm/accepts@1.3.8", "purl": "pkg:npm/accepts@1.3.8"}],
        },
        {"bom-ref": "pkg:npm/jest@29.7.0", "purl": "pkg:npm/jest@29.7.0", "scope": "excluded"},
    ],
    "dependencies": [{"ref": "app", "dependsOn": ["pkg:npm/express@4.18.2"]}],
}

SPDX = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "packages": [
        {"SPDXID": "SPDXRef-Root", "name": "app"},
        {
            "SPDXID": "SPDXRef-A",
            "name": "requests",
            "versionInfo": "2.31.0",
            "licenseConcluded": "Apache-2.0",
            "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.31.0"}
            ],
        },
        {
            "SPDXID": "SPDXRef-B",
            "name": "idna",
            "licenseConcluded": "NOASSERTION",
            "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/idna@3.6"}],
        },
    ],
    "relationships": [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Root",
        },
        {
            "spdxElementId": "SPDXRef-Root",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": "SPDXRef-A",
        },
    ],
}


def test_reading_cyclonedx_and_spdx() -> None:
    cyclonedx = sbom.read("bom.json", json.dumps(CYCLONEDX))
    spdx = sbom.read("spdx.json", json.dumps(SPDX))

    assert [(d.purl, d.direct, d.license) for d in cyclonedx] == [
        ("pkg:npm/express@4.18.2", True, "MIT"),
        ("pkg:npm/accepts@1.3.8", False, None),
    ]
    assert [(d.purl, d.direct, d.license) for d in spdx] == [
        ("pkg:pypi/requests@2.31.0", True, "Apache-2.0"),
        ("pkg:pypi/idna@3.6", False, None),
    ]
    with pytest.raises(sbom.SbomError):
        sbom.read("x.json", '{"hello": 1}')


def _result(repo: Path):  # type: ignore[no-untyped-def]
    config = load_config(repo, environ={})
    return analyse(working_snapshot(repo, config, load_model()), settings_of(config, repo))


def test_imported_sboms_merge_with_the_scan_or_replace_it(git_repo: GitRepo) -> None:
    repo = git_repo({"package.json": '{"dependencies": {"left-pad": "1.3.0"}}'})
    (repo / ".spokeshave" / "sbom").mkdir(parents=True)
    (repo / ".spokeshave" / "sbom" / "bom.json").write_text(json.dumps(CYCLONEDX), encoding="utf-8")

    merged = {item.dependency.purl for item in _result(repo).assessments}
    (repo / "spokeshave.toml").write_text('[open_source]\nsource = "sbom"\n', encoding="utf-8")
    alone = {item.dependency.purl for item in _result(repo).assessments}

    assert merged == {"pkg:npm/left-pad@1.3.0", "pkg:npm/express@4.18.2"}
    assert alone == {"pkg:npm/express@4.18.2"}


def test_sboms_behind_symbolic_links_are_skipped(git_repo: GitRepo, tmp_path: Path) -> None:
    repo = git_repo({"a.py": "x = 1\n"})
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(CYCLONEDX), encoding="utf-8")
    (repo / ".spokeshave" / "sbom").mkdir(parents=True)
    (repo / ".spokeshave" / "sbom" / "bom.json").symlink_to(outside)

    result = _result(repo)

    assert result.assessments == []
    assert any("skipped SBOM bom.json" in note for note in result.notes)


def test_exports_are_deterministic_and_read_back(
    git_repo: GitRepo, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4"}},
            "node_modules/express": {
                "version": "4.18.2",
                "license": "MIT",
                "dependencies": {"accepts": "~0.9.0"},
            },
            "node_modules/accepts": {"version": "0.9.0"},
        },
    }
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"express": "^4"}}',
            "package-lock.json": json.dumps(lock),
        }
    )

    for format_ in sbom.FORMATS:
        output = tmp_path / f"bom.{format_}"
        arguments = ["-C", str(repo), "sbom", "--format", format_, "--output", str(output)]
        assert main(arguments) == EXIT_OK
        first = output.read_text(encoding="utf-8")
        assert main(arguments) == EXIT_OK
        assert output.read_text(encoding="utf-8") == first
        read_back = {(d.purl, d.direct) for d in sbom.read(str(output), first)}
        assert read_back == {("pkg:npm/express@4.18.2", True), ("pkg:npm/accepts@0.9.0", False)}
    capsys.readouterr()

    assert main(["-C", str(repo), "sbom"]) == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["specVersion"] == "1.6"
    express = next(c for c in document["components"] if c["name"] == "express")
    assert {"name": "spokeshave:risk:license", "value": "none"} in express["properties"]
    assert express["licenses"] == [{"expression": "MIT"}]
    assert express["evidence"] == {"occurrences": [{"location": "package-lock.json"}]}
    root = {p["name"] for p in document["metadata"]["component"]["properties"]}
    assert "spokeshave:ratings:license" in root


def test_exports_have_unique_references_a_graph_and_utc_dates(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two manifests that declare one package differently get two components with distinct
    `bom-ref`s; the lockfile's dependency lists become the graph; dates are UTC (SPDX 2.3)."""
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4.18.0"}},
            "node_modules/express": {"version": "4.18.2", "dependencies": {"accepts": "~1.3.8"}},
            "node_modules/accepts": {"version": "1.3.8"},
        },
    }
    repo = git_repo(
        {
            "package.json": '{"dependencies": {"express": "^4.18.0"}}',
            "package-lock.json": json.dumps(lock),
            "a/package.json": '{"dependencies": {"lodash": "^4"}}',
            "b/package.json": '{"dependencies": {"lodash": "~4.17"}}',
        }
    )

    assert main(["-C", str(repo), "sbom", "--format", "cyclonedx-json"]) == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    references = [component["bom-ref"] for component in document["components"]]
    graph = {entry["ref"]: entry["dependsOn"] for entry in document["dependencies"]}

    assert len(references) == len(set(references))
    assert {"pkg:npm/lodash#1", "pkg:npm/lodash#2"} <= set(references)
    assert graph["pkg:npm/express@4.18.2"] == ["pkg:npm/accepts@1.3.8"]
    assert sbom.utc("2026-06-01T10:00:00+02:00") == "2026-06-01T08:00:00Z"
    assert sbom.utc(None) == "1970-01-01T00:00:00Z"
