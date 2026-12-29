"""Verify the launcher with a stand-in for uv."""

import os
import subprocess
from pathlib import Path


def test_start(tmp_path: Path) -> None:
    """Preserve the caller's directory, arguments and uv exit status."""
    root: Path = Path(__file__).resolve().parents[3]
    uv: Path = tmp_path / "uv"
    uv.write_text(
        """#!/usr/bin/env bash
pwd
printf '%s\\n' "$@"
exit 17
""",
        encoding="utf-8",
    )
    uv.chmod(0o700)
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [root / "scripts/start.sh", "--input", "two words", "", "*"],
        cwd=root / "src",
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 17, result.stderr
    assert result.stdout.splitlines() == [
        str(root / "src"),
        "run",
        "--project",
        str(root),
        "--offline",
        "--no-sync",
        "python",
        "-I",
        "-m",
        "bsi.main",
        "--input",
        "two words",
        "",
        "*",
    ]
