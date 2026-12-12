"""Build the CWE-to-category data files of the security and reliability models (SPEC §9.3.2).

The mappings come from views that MITRE publishes in the CWE catalog. A weakness that a view does
not list takes the category of its nearest listed ancestor, so specific CWEs that scanners report
still get one. Ancestors are found through the view's own ChildOf relations when it has them (ISO
5055, view 1305), else through the Research Concepts view (1000): primary parents first, other
parents only when the primary line finds nothing. When several ancestors at the same distance are
listed, the one with the lowest CWE number decides, so an inherited CWE has one category.

Usage (needs network access once, to download the catalog):

    python scripts/build_security_models.py --download
    python scripts/build_security_models.py --catalog path/to/cwec_v5.0.xml

The output in `src/spokeshave/data/security_models/` is committed; Spokeshave never downloads it at
run time.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from pathlib import Path

CATALOG_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
OUTPUT = Path(__file__).resolve().parent.parent / "src" / "spokeshave" / "data" / "security_models"
RESEARCH_VIEW = "1000"
MAX_ANCESTRY = 6

# model name -> (view ID, how categories are formed)
#   "groupings": each grouping member of the view is a category ("A01:2021 - ...")
#   "grouping:<id>": the weaknesses of one grouping, each weakness its own category
#   "members": the weaknesses of the view, each weakness its own category (ranked lists)
MODELS = {
    "owasp-top10-2021": ("1344", "groupings"),
    "owasp-top10-2025": ("1450", "groupings"),
    "cwe-top25": ("1435", "members"),
    "iso-5055-security": ("1305", "grouping:1308"),
    "iso-5055-reliability": ("1305", "grouping:1306"),
    "reliability-top10": ("", "curated"),
}
# Spokeshave's own reliability model (SPEC §9.4): its categories and the CWEs placed in them.
# Inter-process communication has no CWE assigned yet.
RELIABILITY_TOP10 = {
    "inter-process-communication": ("Inter-process communication", ()),
    "logic-and-data-flow": ("Logic and data flow", (480, 481, 482, 483, 484, 570, 571, 665, 670)),
    "memory-allocation-and-release": (
        "Memory allocation and release",
        (401, 415, 416, 590, 762, 789),
    ),
    "concurrency-and-synchronization": (
        "Concurrency and synchronization",
        (362, 366, 367, 543, 567, 662, 667, 820, 821, 833),
    ),
    "pointers": ("Pointers", (476, 690, 824, 825)),
    "resource-management": ("Resource management", (400, 404, 459, 664, 772, 775)),
    "hard-coded-configuration": ("Hard-coded configuration", (547, 1051, 1052)),
    "error-handling": ("Error handling", (248, 390, 391, 392, 396, 397, 703, 754, 755)),
    "arithmetic": ("Arithmetic", (190, 191, 369, 681, 682)),
    "dead-irrelevant-and-obsolete-code": (
        "Dead, irrelevant and obsolete code",
        (477, 561, 563, 1164),
    ),
}
_CATEGORY = re.compile(r"Category (?P<id>A\d\d:\d{4}) - (?P<title>.+)$")


def load_catalog(arguments: argparse.Namespace) -> ET.Element:
    if arguments.catalog:
        return ET.parse(arguments.catalog).getroot()  # noqa: S314 - MITRE's published catalog
    with urllib.request.urlopen(CATALOG_URL, timeout=120) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    name = next(item for item in archive.namelist() if item.endswith(".xml"))
    return ET.fromstring(archive.read(name))  # noqa: S314 - MITRE's published catalog


class Catalog:
    def __init__(self, root: ET.Element) -> None:
        self.ns = root.tag.split("}")[0] + "}"
        self.version = root.get("Version", "")
        self.date = root.get("Date", "")
        self.views = {item.get("ID"): item for item in root.iter(self.ns + "View")}
        self.groupings = {item.get("ID"): item for item in root.iter(self.ns + "Grouping")}
        self.weaknesses = {item.get("ID"): item for item in root.iter(self.ns + "Weakness")}
        # view -> weakness -> [(parent, primary)]
        self.parents: dict[str, dict[str, list[tuple[str, bool]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for weakness_id, weakness in self.weaknesses.items():
            for relation in weakness.iter(self.ns + "Related_Weakness"):
                if relation.get("Nature") == "ChildOf":
                    view = str(relation.get("View_ID"))
                    primary = relation.get("Ordinal") == "Primary"
                    entry = (str(relation.get("CWE_ID")), primary)
                    self.parents[view][str(weakness_id)].append(entry)

    def members(self, element: ET.Element, view: str) -> list[str]:
        return [
            str(member.get("CWE_ID"))
            for member in element.iter(self.ns + "Has_Member")
            if member.get("View_ID") == view
        ]

    def name(self, cwe: str) -> str:
        item = self.weaknesses.get(cwe)
        if item is None:
            item = self.groupings.get(cwe)
        return item.get("Name", "") if item is not None else ""


def build(catalog: Catalog, model: str) -> dict[str, object]:
    view, how = MODELS[model]
    if how == "curated":
        categories, direct = _curated()
    elif how == "groupings":
        categories, direct = _from_groupings(catalog, view)
    else:
        categories, direct = _from_weaknesses(catalog, view, how)
    mapping = {cwe: sorted(found) for cwe, found in direct.items()}
    for cwe in catalog.weaknesses:
        if cwe not in mapping and (inherited := _inherited(catalog, str(cwe), direct, view)):
            mapping[str(cwe)] = sorted(inherited)
    return {
        "model": model,
        "source": (
            f"MITRE CWE {catalog.version} ({catalog.date}), view {view}"
            if view
            else f"Spokeshave's own, on MITRE CWE {catalog.version} ({catalog.date})"
        ),
        "categories": dict(sorted(categories.items())),
        "cwe": dict(sorted(mapping.items(), key=lambda item: int(item[0]))),
    }


Built = tuple[dict[str, str], dict[str, set[str]]]


def _curated() -> Built:
    categories: dict[str, str] = {}
    direct: dict[str, set[str]] = defaultdict(set)
    for category, (title, cwes) in RELIABILITY_TOP10.items():
        categories[category] = title
        for cwe in cwes:
            direct[str(cwe)].add(category)
    return categories, direct


def _from_groupings(catalog: Catalog, view: str) -> Built:
    """Each grouping of the view is a category (`A01:2021 - Broken Access Control`)."""
    categories: dict[str, str] = {}
    direct: dict[str, set[str]] = defaultdict(set)
    for grouping_id in catalog.members(catalog.views[view], view):
        match = _CATEGORY.search(catalog.name(grouping_id))
        if match is not None:
            categories[match["id"]] = match["title"]
            for cwe in catalog.members(catalog.groupings[grouping_id], view):
                direct[cwe].add(match["id"])
    return categories, direct


def _from_weaknesses(catalog: Catalog, view: str, how: str) -> Built:
    """Each weakness of the view (or of one grouping) is its own category."""
    categories: dict[str, str] = {}
    direct: dict[str, set[str]] = defaultdict(set)
    source = catalog.views[view]
    if how.startswith("grouping:"):
        source = catalog.groupings[how.split(":", 1)[1]]
    for rank, cwe in enumerate(catalog.members(source, view), start=1):
        label = f"CWE-{cwe}"
        categories[label] = (f"#{rank} " if how == "members" else "") + catalog.name(cwe)
        direct[cwe].add(label)
    return categories, direct


def _inherited(catalog: Catalog, cwe: str, direct: dict[str, set[str]], view: str) -> set[str]:
    """The categories of the nearest ancestor that the view lists."""
    hierarchies = [view] if view and view != RESEARCH_VIEW and view in catalog.parents else []
    for hierarchy in [*hierarchies, RESEARCH_VIEW]:
        for primary_only in (True, False):
            found = _nearest(catalog.parents[hierarchy], cwe, direct, primary_only=primary_only)
            if found:
                return found
    return set()


def _nearest(
    parents: dict[str, list[tuple[str, bool]]],
    cwe: str,
    direct: dict[str, set[str]],
    *,
    primary_only: bool,
) -> set[str]:
    frontier, seen = {cwe}, {cwe}
    for _ in range(MAX_ANCESTRY):
        frontier = {
            parent
            for node in frontier
            for parent, primary in parents.get(node, ())
            if primary or not primary_only
        } - seen
        seen |= frontier
        listed = sorted((node for node in frontier if direct.get(node)), key=int)
        if listed:
            return set(direct[listed[0]])
        if not frontier:
            return set()
    return set()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--download", action="store_true", help=f"download {CATALOG_URL}")
    source.add_argument("--catalog", type=Path, help="a downloaded cwec_*.xml file")
    arguments = parser.parse_args()
    catalog = Catalog(load_catalog(arguments))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for model in MODELS:
        data = build(catalog, model)
        target = OUTPUT / f"{model}.json"
        target.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"{target.name}: {len(data['categories'])} categories, {len(data['cwe'])} CWEs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
