"""Exercise the installed type checker with the project configuration."""

import subprocess


def test_strict_type_checking() -> None:
    """Reject missing annotations, explicit Any and incomplete generic types."""
    source: str = """from typing import Any

def identity(value):
    return value

items: list = []
data: Any = None
"""
    result: subprocess.CompletedProcess[str] = subprocess.run(
        ["mypy", "-c", source], capture_output=True, text=True, check=False
    )
    assert result.returncode == 1, result.stderr
    for code in ("no-untyped-def", "type-arg", "explicit-any"):
        assert f"[{code}]" in result.stdout, result.stdout
