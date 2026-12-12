"""Build the CWE benchmark: the severity a finding gets before triage (SPEC §9.3.3).

For each CWE and attack vector, the benchmark score is the average CVSS base score (v4.0 where NVD
has one, else v3.1) of the CVEs published in the five years before the model's release that carry
that CWE and attack vector. With fewer than 20 such CVEs, the CVEs of the CWE's nearest ancestors
(ChildOf in the Research Concepts view) are used instead.

Inputs are NVD's yearly JSON 2.0 feeds and MITRE's CWE catalog, downloaded beforehand:

    curl -O https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.gz   # one per year
    python scripts/build_cwe_benchmark.py --feeds DIR --catalog cwec_v5.0.xml --model-year 2026

The output in `src/spokeshave/data/benchmark/` is committed; Spokeshave never downloads data at
run time.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

OUTPUT = Path(__file__).resolve().parent.parent / "src" / "spokeshave" / "data" / "benchmark"
MINIMUM_CVES = 20
YEARS = 5
MAX_ANCESTRY = 6
_CWE = re.compile(r"^CWE-(\d+)$")
_VECTORS = {"NETWORK": "N", "ADJACENT": "A", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P"}


def parents(catalog: Path) -> dict[str, set[str]]:
    root = ET.parse(catalog).getroot()  # noqa: S314 - MITRE's published catalog
    ns = root.tag.split("}")[0] + "}"
    found: dict[str, set[str]] = defaultdict(set)
    for weakness in root.iter(ns + "Weakness"):
        for relation in weakness.iter(ns + "Related_Weakness"):
            if relation.get("Nature") == "ChildOf" and relation.get("View_ID") == "1000":
                found[str(weakness.get("ID"))].add(str(relation.get("CWE_ID")))
    return found


def cves(feeds: Path, first: str, last: str) -> Iterator[dict[str, Any]]:
    """CVE records published between two dates (inclusive), from every feed in a directory."""
    for feed in sorted(feeds.glob("nvdcve-2.0-*.json.gz")):
        with gzip.open(feed, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            published = str(cve.get("published", ""))[:10]
            if first <= published <= last and cve.get("vulnStatus") != "Rejected":
                yield cve


def _metric(cve: dict[str, Any]) -> tuple[float, str] | None:
    """The base score and attack vector: CVSS v4.0 where present, else v3.1; NVD's own first."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31"):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda entry: entry.get("type") != "Primary")
        for entry in entries:
            data = entry.get("cvssData", {})
            vector = _VECTORS.get(str(data.get("attackVector", "")))
            score = data.get("baseScore")
            if vector and isinstance(score, int | float):
                return float(score), vector
    return None


def _weaknesses(cve: dict[str, Any]) -> set[str]:
    found = set()
    for weakness in cve.get("weaknesses", []):
        for description in weakness.get("description", []):
            match = _CWE.match(str(description.get("value", "")))
            if match:
                found.add(match.group(1))
    return found


def build(feeds: Path, catalog: Path, model_year: int) -> dict[str, Any]:
    first, last = f"{model_year - YEARS}-01-01", f"{model_year - 1}-12-31"
    samples: dict[tuple[str, str], list[float]] = defaultdict(list)
    total = 0
    for cve in cves(feeds, first, last):
        metric = _metric(cve)
        if metric is None:
            continue
        total += 1
        score, vector = metric
        for cwe in _weaknesses(cve):
            samples[(cwe, vector)].append(score)
    ancestry = parents(catalog)
    cwes = {cwe for cwe, _ in samples} | set(ancestry)
    scores: dict[str, dict[str, float]] = {}
    for cwe in sorted(cwes, key=int):
        row = {}
        for vector in "NALP":
            found = _score(cwe, vector, samples, ancestry)
            if found is not None:
                row[vector] = round(found, 2)
        if row:
            scores[cwe] = row
    return {
        "period": f"{first} to {last}",
        "source": "NVD CVE JSON 2.0 feeds and MITRE CWE catalog (ChildOf, view 1000)",
        "minimum_cves": MINIMUM_CVES,
        "cves_with_scores": total,
        "scores": scores,
    }


def _score(
    cwe: str,
    vector: str,
    samples: dict[tuple[str, str], list[float]],
    ancestry: dict[str, set[str]],
) -> float | None:
    """The average for a CWE, or for its nearest ancestors with enough CVEs."""
    level = {cwe}
    for _ in range(MAX_ANCESTRY + 1):
        pooled = [score for node in level for score in samples.get((node, vector), [])]
        if len(pooled) >= MINIMUM_CVES:
            return sum(pooled) / len(pooled)
        level = {parent for node in level for parent in ancestry.get(node, ())}
        if not level:
            return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--feeds", type=Path, required=True, help="directory of nvdcve-2.0-*.json.gz"
    )
    parser.add_argument("--catalog", type=Path, required=True, help="MITRE cwec_*.xml")
    parser.add_argument("--model-year", type=int, required=True, help="2026 for spokeshave-2026")
    arguments = parser.parse_args()
    data = build(arguments.feeds, arguments.catalog, arguments.model_year)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    target = OUTPUT / f"cwe-benchmark-{arguments.model_year}.json"
    target.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{target.name}: {len(data['scores'])} CWEs from {data['cves_with_scores']} CVEs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
