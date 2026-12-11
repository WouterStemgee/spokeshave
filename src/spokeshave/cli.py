"""Command-line entry point."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from spokeshave import __version__


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="spokeshave",
        description="Open, local-first code quality guardrails for coding agents.",
    )
    parser.add_argument("--version", action="version", version=f"spokeshave {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the process exit code."""
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0
