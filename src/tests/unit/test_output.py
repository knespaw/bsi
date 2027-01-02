"""Report publication preserves existing paths and does not leave staging files."""

from pathlib import Path

import pytest

from bsi.infrastructure.output import OutputError, save_report


def test_publish(tmp_path: Path) -> None:
    path: Path = tmp_path / "résultat.json"
    save_report(path, '{"id":"ą"}')
    assert path.read_text(encoding="utf-8") == '{"id":"ą"}\n'
    assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(OutputError, match="already exists"):
        save_report(path, "{}")
    assert path.read_text(encoding="utf-8") == '{"id":"ą"}\n'
    assert list(tmp_path.iterdir()) == [path]


def test_missing_parent(tmp_path: Path) -> None:
    with pytest.raises(OutputError, match="Cannot save"):
        save_report(tmp_path / "absent" / "report.json", "{}")
    assert not list(tmp_path.iterdir())
