"""Spokeshave: open, local-first code quality guardrails for coding agents."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("spokeshave")
except PackageNotFoundError:  # pragma: no cover - only when imported from an uninstalled tree
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
