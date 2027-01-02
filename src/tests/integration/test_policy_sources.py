"""Compare the CLI's explicit, repeated and directory forms using real files."""

import json
import subprocess
from pathlib import Path

import pytest

ROOT: Path = Path(__file__).resolve().parents[3]
PARTS: Path = ROOT / "examples/policies"
FILES: list[Path] = [
    PARTS / "01-duration.toml",
    PARTS / "02-network.yaml",
    PARTS / "03-budget.json",
]


@pytest.mark.parametrize(
    "sources", [[PARTS], FILES, [FILES[0], "--policy", *FILES[1:]]]
)
def test_policy_sources(tmp_path: Path, sources: list[str | Path]) -> None:
    cmd: list[str | Path] = [
        ROOT / "scripts/start.sh",
        "audit",
        ROOT / "examples/agent.toml",
        "--policy",
        *sources,
    ]
    result: subprocess.CompletedProcess[str] = subprocess.run(
        cmd, cwd=tmp_path, text=True, capture_output=True, check=True
    )
    assert not list(tmp_path.iterdir())
    output: Path = tmp_path / "report.json"
    saved: subprocess.CompletedProcess[str] = subprocess.run(
        [*cmd, "--output", output],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    )
    assert saved.stdout == result.stdout
    report = json.loads(output.read_text())
    lines: list[str] = result.stdout.splitlines()
    assert lines[-1] == report["decision"] == "COMPLIANT"
    assert [line.split()[0] for line in lines[1:-1]] == [
        f"{item['rule_id']}#{item['num']}" for item in report["results"]
    ]
    assert report["policy_version"] == "1.0, 1.1"
    assert [r["rule_id"] for r in report["results"]] == [
        "LIM-001",
        "ISO-001",
        "LIM-002",
    ]
