"""Publish a complete, private JSON report without replacing any existing path."""

import logging
from pathlib import Path
from tempfile import NamedTemporaryFile

from bsi.infrastructure.events import event


class OutputError(OSError):
    """An output diagnostic that omits paths and report contents."""


def save_report(path: Path, content: str) -> None:
    """Publish a finished report using an exclusive link in the same directory."""
    try:
        with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8") as temp:
            temp.write(content + "\n")
            temp.flush()
            path.hardlink_to(temp.name)
    except FileExistsError:
        raise OutputError(
            "Report destination already exists. Choose a new file."
        ) from None
    except OSError:
        raise OutputError(
            "Cannot save report. Check directory permissions and hard link support."
        ) from None
    event(logging.INFO, "JSON audit report saved", encoding="json")
