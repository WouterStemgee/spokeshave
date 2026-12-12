"""Build the CWE benchmark: the severity a finding gets before triage (SPEC §9.3.3).

For each CWE and attack vector, the benchmark score is the average CVSS base score (v4.0 where NVD
has one, else v3.1) of the CVEs published in the five years before the model's release that carry
that CWE and attack vector. With fewer than 20 such CVEs, the CVEs of the CWE's nearest ancestors
(ChildOf in the Research Concepts view) are used instead. When no ancestor has enough CVEs with
that attack vector, the next more exposed vector's score is used (Physical, then Local, Adjacent
and Network): an upper bound, so less exposure never means a higher score. Failing that, the CWE's
CVEs of every attack vector are pooled the same way, and last the average of all CVEs with that
attack vector. So every CWE in the catalog has a score for every attack vector.

Inputs are every yearly NVD JSON 2.0 feed (2002 up to the model's last year: NVD files a CVE by the
year in its identifier, so older feeds also hold CVEs published in the period) and MITRE's CWE
catalog, downloaded beforehand:

    for year in $(seq 2002 2025); do
      curl -O https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$year.json.gz
    done
    python scripts/build_cwe_benchmark.py --feeds DIR --catalog cwec_v5.0.xml --model-year 2026

The output records the feeds it read, with their timestamps, and the catalog version.

The output in `src/spokeshave/data/benchmark/` is committed; Spokeshave never downloads data at
run time.
"""

from __future__ import annotations

import argparse
import gzip
import json
import math
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterator
from fractions import Fraction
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


FIRST_FEED = 2002


def feed_files(feeds: Path, model_year: int) -> list[Path]:
    """Every yearly feed up to the model's last year; a missing one is an error, not a gap."""
    files = [feeds / f"nvdcve-2.0-{year}.json.gz" for year in range(FIRST_FEED, model_year)]
    missing = [file.name for file in files if not file.is_file()]
    if missing:
        raise SystemExit(f"missing feeds: {', '.join(missing)}")
    return files


def cves(
    files: list[Path], first: str, last: str, read: dict[str, str]
) -> Iterator[dict[str, Any]]:
    """CVE records published between two dates (inclusive); `read` collects each feed's
    timestamp."""
    for feed in files:
        with gzip.open(feed, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        read[feed.name] = str(data.get("timestamp", ""))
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
    read: dict[str, str] = {}
    for cve in cves(feed_files(feeds, model_year), first, last, read):
        metric = _metric(cve)
        if metric is None:
            continue
        total += 1
        score, vector = metric
        for cwe in _weaknesses(cve):
            samples[(cwe, vector)].append(score)
    ancestry = parents(catalog)
    for (_, vector), values in list(samples.items()):
        samples[("*", vector)] += values  # every CWE, for the last fallback
    cwes = {cwe for cwe, _ in samples if cwe != "*"} | set(ancestry)
    scores: dict[str, dict[str, float]] = {}
    for cwe in sorted(cwes, key=int):
        scores[cwe] = {vector: _fallback(cwe, vector, samples, ancestry) for vector in "NALP"}
    return {
        "period": f"{first} to {last}",
        "source": "NVD CVE JSON 2.0 feeds and MITRE CWE catalog (ChildOf, view 1000)",
        "catalog": f"{catalog.name} (version {_catalog_version(catalog)})",
        "feeds": dict(sorted(read.items())),
        "minimum_cves": MINIMUM_CVES,
        "cves_with_scores": total,
        "scores": scores,
    }


def _mean(scores: list[float]) -> float:
    """The average, computed exactly from the scores' tenths and truncated to two decimals, so a
    stored score never rounds up across a severity band's lower bound (6.996 stays medium)."""
    tenths = sum(round(score * 10) for score in scores)
    return math.floor(Fraction(tenths, len(scores) * 10) * 100) / 100


def _catalog_version(catalog: Path) -> str:
    root = ET.parse(catalog).getroot()  # noqa: S314 - MITRE's published catalog
    return f"{root.get('Version')}, {root.get('Date')}"


def _fallback(
    cwe: str,
    vector: str,
    samples: dict[tuple[str, str], list[float]],
    ancestry: dict[str, set[str]],
) -> float:
    """The CWE's score for an attack vector: from its own or its ancestors' CVEs with that vector,
    else with the next more exposed vector, else with any vector, else the average of all CVEs
    with that vector."""
    found = None
    for candidate in _MORE_EXPOSED[vector]:
        found = _score(cwe, candidate, samples, ancestry)
        if found is not None:
            break
    if found is None:
        pooled = {
            (node, "any"): [
                score for (key, _), values in samples.items() if key == node for score in values
            ]
            for node in _lineage(cwe, ancestry)
        }
        found = _score(cwe, "any", pooled, ancestry)
    if found is None:
        everything = samples[("*", vector)]
        found = _mean(everything)
    return found


# Each attack vector followed by the more exposed ones, nearest first.
_MORE_EXPOSED = {"N": "N", "A": "AN", "L": "LAN", "P": "PLAN"}


def _lineage(cwe: str, ancestry: dict[str, set[str]]) -> set[str]:
    level, seen = {cwe}, {cwe}
    for _ in range(MAX_ANCESTRY):
        level = {parent for node in level for parent in ancestry.get(node, ())} - seen
        seen |= level
    return seen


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
            return _mean(pooled)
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
