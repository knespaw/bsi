"""Check the project lint rules against isolated source snippets."""

import subprocess

import pytest


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("import sys\nimport os\n", "I001"),
        ("print(missing)\n", "F821"),
        ("value = 1  \n", "W291"),
        ("# " + "word " * 17 + "ab\n", "E501"),
    ],
)
def test_lint_rule(source: str, rule: str) -> None:
    """Verify that Ruff reports the expected violation."""
    result: subprocess.CompletedProcess[str] = subprocess.run(
        ["ruff", "check", "--output-format=concise", "-"],
        input=source,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1, result.stderr
    assert rule in result.stdout, result.stdout


def test_formatting() -> None:
    """Check indentation, spacing and quote normalization."""
    result: subprocess.CompletedProcess[str] = subprocess.run(
        ["ruff", "format", "-"],
        input="if True:\n  name='bsi'\n",
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == 'if True:\n    name = "bsi"\n'
