"""Check CLI status codes, diagnostics and stream separation."""

from pathlib import Path

import pytest

from bsi.main import main


def test_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--log-level", "info", "validate", "examples/agent.toml"]) == 0
    assert "INFO" in capsys.readouterr().err
    assert (
        main(
            ["validate", "examples/policy.yaml", "--kind", "policy", "--format", "json"]
        )
        == 0
    )
    assert capsys.readouterr().out.strip() == '{"valid":true}'
    assert (
        main(
            ["audit", "examples/hosted.json", "--policy", "examples/policy.yaml", "-q"]
        )
        == 1
    )
    assert capsys.readouterr().err == ""
    assert main(["-q", "validate", "missing.json", "-v"]) == 2
    assert main(["bad-argument"]) == 2
    assert main(["audit", "examples/agent.toml"]) == 2
    assert main(["validate", "missing.json"]) == 2
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0


def test_no_leaks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path: Path = tmp_path / "private-marker.json"
    path.write_text('{"api_key":"private-marker"}')
    assert main(["validate", str(path), "-vv"]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "INVALID_INPUT" in output.err
    assert "private-marker" not in output.err


def test_policy_arguments(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Exercise repeated arguments, validation and output errors."""
    assert main(["validate", "a", "b"]) == 2
    assert main(["audit", "--policy", "examples/policies"]) == 2
    assert main(["validate", "examples/policies", "--kind", "policy"]) == 0
    args: list[str] = [
        "audit",
        "--policy",
        "examples/policies",
        "--agent",
        "examples/agent.toml",
    ]
    assert main(args) == 0
    target: Path = tmp_path / "report.json"
    assert main([*args, "-o", str(target)]) == 0
    expected: str = target.read_text()
    capsys.readouterr()
    assert main([*args, "--output", str(target)]) == 2
    assert target.read_text() == expected
    assert "OUTPUT_ERROR" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        ["--agent", "a", "--agent", "b"],
        ["a", "--agent", "b"],
    ],
)
def test_duplicate_agent(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", *args, "--policy", "examples/policies"]) == 2
    assert "Invalid agent" not in capsys.readouterr().err
