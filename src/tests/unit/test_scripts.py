"""Check shell syntax without executing any script commands."""

import os
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize("name", ["install.sh", "start.sh"])
def test_script_syntax(name: str) -> None:
    """Check that the script is executable and parses as Bash."""
    script: Path = Path(__file__).resolve().parents[3] / "scripts" / name
    assert os.access(script, os.X_OK)
    subprocess.run(["bash", "-n", str(script)], check=True)
