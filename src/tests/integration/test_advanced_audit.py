"""Exercise the combined policy using the installed CLI."""

import json
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("original", "replacement", "code", "decision"),
    [
        ("analyst-model", "analyst-model", 0, "COMPLIANT"),
        (
            "destination: analyst-model",
            "destination: remote-backup",
            1,
            "NON_COMPLIANT",
        ),
        ("  max_cost_usd_cents: 50", "  max_cost_usd_cents: -1", 2, "INVALID_INPUT"),
        ("  max_cost_usd_cents: 50", "", 3, "INDETERMINATE"),
    ],
)
def test_advanced_audit(
    tmp_path: Path, original: str, replacement: str, code: int, decision: str
) -> None:
    root: Path = Path(__file__).resolve().parents[3]
    agent: Path = tmp_path / "agent.yaml"
    output: Path = tmp_path / "result.json"
    source: str = (root / "examples/advanced-agent.yaml").read_text()
    agent.write_text(source.replace(original, replacement))
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            root / "scripts/start.sh",
            "audit",
            agent,
            "--policy",
            root / "examples/advanced-policy.yaml",
            "--output",
            output,
            "--format",
            "json",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == code, result.stderr
    assert "team/analyst" not in result.stderr + result.stdout
    assert "Summarize authorized" not in result.stderr + result.stdout
    if result.returncode == 2:
        assert not output.exists()
        assert not result.stdout
        assert json.loads(result.stderr)["reason"] == decision
    else:
        assert output.read_text(encoding="utf-8") == result.stdout
        report = json.loads(result.stdout)
        assert report["decision"] == decision
        assert len(report["results"]) == 14
        if result.returncode == 0:
            assert all(item["status"] == "PASS" for item in report["results"])
