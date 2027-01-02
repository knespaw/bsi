"""Application logging with a fixed, non-sensitive event vocabulary."""

import json
import logging
from datetime import UTC, datetime
from typing import TextIO

LOGGER: logging.Logger = logging.getLogger("bsi")


class EventFormatter(logging.Formatter):
    """Render one UTC JSON object per event, including source coordinates."""

    def format(self, record: logging.LogRecord) -> str:
        """Only include context supplied through the application's event API."""
        timestamp: str = datetime.fromtimestamp(record.created, UTC).isoformat(
            timespec="milliseconds"
        )
        return json.dumps(
            {
                "timestamp": timestamp,
                "level": record.levelname,
                "process_name": record.processName,
                "process_id": record.process,
                "thread_name": record.threadName,
                "thread_id": record.thread,
                "file": record.filename,
                "function": record.funcName,
                "line": record.lineno,
                **getattr(record, "context", {}),
                "message": record.getMessage(),
            }
        )


def configure_logging(level: int) -> None:
    """Replace the application handler without changing the root logger."""
    handler: logging.StreamHandler[TextIO] = logging.StreamHandler()
    handler.setFormatter(EventFormatter())
    LOGGER.handlers[:] = [handler]
    LOGGER.propagate = False
    LOGGER.setLevel(level)


def event(
    level: int,
    message: str,
    *,
    component: type[object] | None = None,
    command: str | None = None,
    kind: str | None = None,
    encoding: str | None = None,
    decision: str | None = None,
    count: int | None = None,
    section: str | None = None,
    num: int | None = None,
    field_path: str | None = None,
    part: int | None = None,
    reason: str | None = None,
) -> None:
    """Emit safe metadata. Never pass document values or raw exceptions."""
    if not LOGGER.isEnabledFor(level):
        return
    fields: dict[str, str | int | None] = {
        "class": component.__name__ if component else None,
        "command": command,
        "kind": kind,
        "format": encoding,
        "decision": decision,
        "count": count,
        "reason": reason,
        "section": section,
        "num": num,
        "field_path": field_path,
        "part": part,
    }
    context: dict[str, str | int] = {
        key: value for key, value in fields.items() if value is not None
    }
    LOGGER.log(level, message, extra={"context": context}, stacklevel=2)
