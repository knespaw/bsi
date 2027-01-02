"""Reject ambiguous, excessive and nonportable input before schema checks."""

import json
from pathlib import Path

import pytest

from bsi.infrastructure.loader import (
    MAX_DEPTH,
    MAX_ITEMS,
    DocumentLoader,
    InputError,
    policy_files,
)


@pytest.mark.parametrize(
    ("suffix", "text"),
    [
        ("json", '{"a":1,"a":2}'),
        ("toml", "a=1\na=2"),
        ("yaml", "a: 1\na: 2"),
        ("json", "[]"),
        ("yml", ""),
        ("yaml", "a: &a [1]\nb: *a"),
        ("yaml", "a: *unknown"),
        ("yaml", "1: x"),
        ("yaml", "a: !!str test"),
        ("yaml", "a: 2020-01-01"),
        ("yaml", "a: 1\n---\na: 2"),
        ("toml", "a=nan"),
        ("json", '{"a":Infinity}'),
        ("txt", "{}"),
        ("yaml", "a: " + "[" * MAX_DEPTH + "]" * MAX_DEPTH),
        ("json", '{"a":' + "[" * MAX_DEPTH + "]" * MAX_DEPTH + "}"),
        ("json", json.dumps({"a": [1] * (MAX_ITEMS + 1)})),
    ],
)
def test_bad_input(tmp_path: Path, suffix: str, text: str) -> None:
    path: Path = tmp_path / f"document.{suffix}"
    path.write_text(text)
    with pytest.raises(InputError):
        DocumentLoader().read(path)


def test_boundaries(tmp_path: Path) -> None:
    path: Path = tmp_path / "case.JSON"
    with pytest.raises(InputError):
        DocumentLoader().read(path)
    path.write_bytes(b"\xff")
    with pytest.raises(InputError):
        DocumentLoader().read(path)
    text: str = (
        '{"a":'
        + "[" * (MAX_DEPTH - 2)
        + json.dumps([1] * MAX_ITEMS)
        + "]" * (MAX_DEPTH - 2)
        + "}"
    )
    path.write_text(text)
    assert json.loads(DocumentLoader().read(path)) == json.loads(text)


def test_read_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path: Path = tmp_path / "agent.json"
    path.touch()

    def denied(*args: object, **kwargs: object) -> None:
        raise PermissionError

    monkeypatch.setattr(Path, "read_bytes", denied)
    with pytest.raises(InputError, match="Cannot read"):
        DocumentLoader().read(path)


def test_policy_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ignore unrelated files and subdirectories without ignoring missing input."""
    (tmp_path / "note.txt").touch()
    nested: Path = tmp_path / "nested"
    nested.mkdir()
    (nested / "sub.json").touch()
    with pytest.raises(InputError, match="contains no"):
        list(policy_files([tmp_path]))
    part: Path = tmp_path / "POLICY.YML"
    part.touch()
    assert list(policy_files([tmp_path])) == [part]

    def denied(path: Path) -> None:
        raise PermissionError

    monkeypatch.setattr(Path, "iterdir", denied)
    with pytest.raises(InputError, match="Cannot list"):
        list(policy_files([tmp_path]))


@pytest.mark.parametrize("suffix", ["json", "toml", "yaml"])
def test_large_document(tmp_path: Path, suffix: str) -> None:
    """Read a complete value beyond the previous one MiB boundary."""
    value: str = "x" * (1024 * 1024) + "tail"
    path: Path = tmp_path / f"large.{suffix}"
    path.write_text(
        f'key = "{value}"' if suffix == "toml" else json.dumps({"key": value})
    )
    assert json.loads(DocumentLoader().read(path))["key"] == value
