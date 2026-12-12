"""Build `src/spokeshave/data/cvss4.json`: the CVSS v4.0 scoring tables of FIRST's reference
calculator (https://github.com/FIRSTdotorg/cvss-v4-calculator, BSD-2-Clause).

Usage: python scripts/build_cvss4_data.py <folder with cvss_lookup.js, max_composed.js,
max_severity.js and LICENSE from the commit below>

The tables are data. Spokeshave's scoring code (`spokeshave.cvss`) is its own implementation of
the algorithm in the specification and in that calculator.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPOSITORY = "https://github.com/FIRSTdotorg/cvss-v4-calculator"
COMMIT = "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a"
OUTPUT = Path(__file__).resolve().parents[1] / "src" / "spokeshave" / "data" / "cvss4.json"


def object_literal(source: str) -> object:
    """The object literal assigned in a JavaScript file, as JSON."""
    text = re.sub(r"//[^\n]*", "", source)
    text = text[text.index("{") : text.rindex("}") + 1]
    text = re.sub(r"([{,]\s*)(\w+)\s*:", r'\1"\2":', text)  # bare keys
    text = re.sub(r",(\s*[}\]])", r"\1", text)  # trailing commas
    return json.loads(text)


def main(folder: Path) -> None:
    data = {
        "source": f"{REPOSITORY}/tree/{COMMIT}",
        "license": "BSD-2-Clause",
        "copyright": "Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors",
        "lookup": object_literal((folder / "cvss_lookup.js").read_text(encoding="utf-8")),
        "max_composed": object_literal((folder / "max_composed.js").read_text(encoding="utf-8")),
        "max_severity": object_literal((folder / "max_severity.js").read_text(encoding="utf-8")),
    }
    lookup = data["lookup"]
    if not isinstance(lookup, dict) or len(lookup) < 200:  # noqa: PLR2004 - 270 macrovectors
        raise SystemExit("unexpected lookup table")
    OUTPUT.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT} ({len(lookup)} macrovectors)")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
