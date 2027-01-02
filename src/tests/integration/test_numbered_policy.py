"""Compose compatible bounds and reject invalid policies before writing."""

import json
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("minimum", "number", "note", "code"),
    [
        (600, 2, "Review the run budget.", 0),
        (601, 2, "Review the run budget.", 2),
        (590, 1, "Review the run budget.", 2),
        (590, 0, "Review the run budget.", 2),
        (590, True, "Review the run budget.", 2),
        (590, 2, "password=PRIVATE_MARKER", 2),
        (590, 2, "Review the run budget.", 1),
    ],
)
def test_numbered_policy(
    tmp_path: Path, minimum: int, number: int, note: str, code: int
) -> None:
    other: Path = tmp_path / "extra.json"
    target: Path = tmp_path / "result.json"
    field: str = "limits.max_duration_seconds"
    other.write_text(
        json.dumps(
            dict(
                schema_version="1.0",
                id="engineering",
                version="2",
                rules=[
                    dict(
                        id="TIME",
                        kind="conditional",
                        severity="high",
                        require=[
                            dict(num=1, field=field, op="at_least", value=minimum),
                            dict(
                                num=number,
                                field=field,
                                op="at_most",
                                value=max(minimum, 599),
                                message=note,
                            ),
                        ],
                    )
                ],
            )
        )
    )
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [
            "scripts/start.sh",
            "audit",
            "examples/agent.toml",
            "--policy",
            "examples/policies",
            other,
            "--output",
            target,
            "-vv",
        ],
        text=True,
        capture_output=True,
    )
    assert result.returncode == code, result.stderr
    assert "PRIVATE_MARKER" not in result.stderr + result.stdout
    assert target.exists() == (code != 2)
    if code == 1:
        item = json.loads(target.read_text())["results"][-1]
        assert item["num"] == 2
        assert item["message"].endswith("Expected at most 599, got 600. " + note)
        assert item["remediation_code"] == "ADJUST_MAX_DURATION_SECONDS"
        assert note not in result.stderr
        assert note in result.stdout
