"""Audit the valid hosted configuration against the local policy."""

import json
import subprocess
from pathlib import Path


def test_hosted_audit() -> None:
    """Report exactly the two policy violations and return exit code one."""
    root: Path = Path(__file__).resolve().parents[3]
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            root / "scripts/start.sh",
            "audit",
            "hosted.json",
            "--policy",
            "policy.yaml",
            "--format",
            "json",
        ],
        cwd=root / "examples",
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert report["decision"] == "NON_COMPLIANT"
    assert report["agent_id"] == "hosted-assistant"
    assert len(report["results"]) == 13
    assert {
        item["rule_id"]: item["status"]
        for item in report["results"]
        if item["status"] != "PASS"
    } == {"MOD-001": "FAIL", "ISO-001": "FAIL"}
    assert json.loads(result.stderr)["decision"] == "NON_COMPLIANT"
