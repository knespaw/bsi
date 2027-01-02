"""Conflicting policy files cannot produce a partial report."""

import subprocess
from pathlib import Path


def test_policy_conflict(tmp_path: Path) -> None:
    root: Path = Path(__file__).resolve().parents[3]
    examples: Path = root / "examples"
    target: Path = tmp_path / "report.json"
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            root / "scripts/start.sh",
            "audit",
            examples / "agent.toml",
            "--policy",
            examples / "policies",
            examples / "policy.yaml",
            "-o",
            target,
            "-vv",
        ],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert not target.exists()
    assert not result.stdout
    assert "Rule evaluated" not in result.stderr
    assert "INVALID_INPUT" in result.stderr
