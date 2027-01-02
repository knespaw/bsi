"""Reject moving references in every document before producing any output."""

import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("filename", "original", "new"),
    [
        ("advanced-agent.yaml", '\nversion: "1.0"\n', "\n"),
        ("advanced-agent.yaml", 'schema_version: "1.0"', 'schema_version: "1.1"'),
        ("advanced-agent.yaml", 'revision: "2026-01"', "revision: latest"),
        ("advanced-agent.yaml", 'version: "2.0.1"', 'version: "2.*"'),
        ("advanced-agent.yaml", 'version: "1.2.0"', "version: stable"),
        ("advanced-agent.yaml", '  version: "1.0"', '  version: ">=1.0"'),
        ("advanced-agent.yaml", "remote-backup@2.1.0", "remote-backup"),
        ("advanced-agent.yaml", "custom_code: false", "engine_version: latest"),
        ("advanced-policy.yaml", 'version: "1.0"', "version: main"),
        ("advanced-policy.yaml", 'value: "2.0.1"', "value: latest"),
        (
            "advanced-policy.yaml",
            'op: eq, value: "1.2.0"',
            'op: in, value: ["1", stable]',
        ),
    ],
)
def test_version_contract(
    tmp_path: Path, filename: str, original: str, new: str
) -> None:
    examples: Path = Path("examples")
    source: str = (examples / filename).read_text()
    assert original in source
    invalid: Path = tmp_path / filename
    invalid.write_text(source.replace(original, new, 1))
    agent: Path = invalid if "agent" in filename else examples / "advanced-agent.yaml"
    policy: Path = (
        invalid if "policy" in filename else examples / "advanced-policy.yaml"
    )
    result: subprocess.CompletedProcess[str] = subprocess.run(
        ["scripts/start.sh", "audit", agent, "--policy", policy],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2, result.stderr
    assert "INVALID_INPUT" in result.stderr
    assert not result.stdout
