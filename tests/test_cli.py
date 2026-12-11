"""Tests for the command-line entry point."""

from __future__ import annotations

import subprocess
import sys

import pytest

from spokeshave import __version__
from spokeshave.cli import main


def test_version_flag_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"spokeshave {__version__}"


def test_no_arguments_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: spokeshave" in capsys.readouterr().out


def test_runs_as_module() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "spokeshave", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )

    assert result.stdout.strip() == f"spokeshave {__version__}"
