"""Run the actual launcher with debug logging and parse both streams."""

import json
import re
import subprocess
from pathlib import Path


def test_cli() -> None:
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            "./scripts/start.sh",
            "audit",
            "examples/agent.toml",
            "--policy",
            "examples/policy.yaml",
            "--format",
            "json",
            "-vv",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    expected: Path = Path(__file__).resolve().parents[3] / "examples" / "report.json"
    assert json.loads(result.stdout) == json.loads(expected.read_text(encoding="utf-8"))
    records: list[dict[str, str | int]] = [
        json.loads(line) for line in result.stderr.splitlines()
    ]
    assert sum(r["message"] == "Rule evaluated" for r in records) == 13
    assert any(r.get("section") == "LIM-001" and r["num"] == 1 for r in records)
    assert records[1]["class"] == "DocumentLoader"
    assert records[1]["function"] == "read"
    for record in records:
        assert {
            "process_name",
            "process_id",
            "thread_name",
            "thread_id",
            "file",
            "function",
            "line",
            "level",
            "timestamp",
            "message",
        } <= record.keys()
        assert re.search(r"\.\d{3}\+00:00$", str(record["timestamp"]))
    assert records[-1]["count"] == 13
    assert "Summarize" not in result.stdout + result.stderr
