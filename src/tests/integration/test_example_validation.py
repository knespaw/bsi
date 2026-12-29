"""Validate the shipped agent and policy examples in separate CLI processes."""

import json
import subprocess
from pathlib import Path

import pytest

ROOT: Path = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    ("name", "kind"),
    [("agent.toml", "agent"), ("hosted.json", "agent"), ("policy.yaml", "policy")],
)
def test_example_validation(name: str, kind: str) -> None:
    """The hosted example is structurally valid even though the audit denies it."""
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            ROOT / "scripts/start.sh",
            "validate",
            name,
            "--kind",
            kind,
            "--format",
            "json",
        ],
        cwd=ROOT / "examples",
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout) == {"valid": True}
    assert result.stderr == ""
