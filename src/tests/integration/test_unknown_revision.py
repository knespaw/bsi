"""Withhold a compliance decision when the model revision is unknown."""

import json
import subprocess
from pathlib import Path


def test_unknown_revision(tmp_path: Path) -> None:
    """Reject an unpinned revision before producing a report."""
    root: Path = Path(__file__).resolve().parents[3]
    examples: Path = root / "examples"
    original: str = (examples / "agent.toml").read_text(encoding="utf-8")
    agent: Path = tmp_path / "agent.toml"
    agent.write_text(
        original.replace('revision = "2026-01"', 'revision = "unknown"'),
        encoding="utf-8",
    )
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            root / "scripts/start.sh",
            "audit",
            agent,
            "--policy",
            examples / "policy.yaml",
            "--format",
            "json",
        ],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert "model.revision" in json.loads(result.stderr)["message"]
