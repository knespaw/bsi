"""Reject invalid copies of examples before an audit can produce a decision."""

import json
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("filename", "original", "replacement", "kind"),
    [
        (
            "agent.toml",
            "max_duration_seconds = 600",
            "max_duration_seconds = -1",
            "agent",
        ),
        (
            "hosted.json",
            '"credentials": []',
            '"credentials": [{"password":"MARKER"}]',
            "agent",
        ),
        ("policy.yaml", "LIM-002", "LIM-001", "policy"),
        ("policy.yaml", "kind: model", "kind: [", "policy"),
    ],
)
def test_invalid_examples(
    tmp_path: Path, filename: str, original: str, replacement: str, kind: str
) -> None:
    """Exit with a sanitized input diagnostic and no report."""
    root: Path = Path(__file__).resolve().parents[3]
    examples: Path = root / "examples"
    source: str = (examples / filename).read_text(encoding="utf-8")
    assert original in source
    invalid: Path = tmp_path / filename
    invalid.write_text(source.replace(original, replacement, 1), encoding="utf-8")
    agent: Path = invalid if kind == "agent" else examples / "agent.toml"
    policy: Path = invalid if kind == "policy" else examples / "policy.yaml"
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            root / "scripts/start.sh",
            "audit",
            agent,
            "--policy",
            policy,
            "--format",
            "json",
        ],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""
    error: dict[str, str] = json.loads(result.stderr)
    assert error["reason"] == "INVALID_INPUT"
    assert f"Invalid {kind}" in error["message"]
    assert "MARKER" not in result.stderr
