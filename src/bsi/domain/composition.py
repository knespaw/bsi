"""Combine independently validated policy documents without overriding rules."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Self

from pydantic_core import PydanticCustomError

from bsi.domain.conflicts import validate_sections
from bsi.domain.policy import Rule, SecurityPolicy


class PolicyConflict(ValueError):
    """A safe diagnostic about incompatible policy parts."""


@dataclass(frozen=True, slots=True)
class PolicyBundle:
    """Preserve file order and all distinct policy revisions for reporting."""

    schema_version: str
    id: str
    version: str
    rules: tuple[Rule, ...]

    @classmethod
    def merge(cls, parts: Iterable[SecurityPolicy]) -> Self:
        """Reject the first cross-file collision before reading another document."""
        first: SecurityPolicy | None = None
        versions: dict[str, None] = {}
        ids: dict[str, int] = {}
        rules: list[Rule] = []
        for index, part in enumerate(parts, start=1):
            if first is None:
                first = part
            elif part.schema_version != first.schema_version or part.id != first.id:
                raise PolicyConflict(
                    f"Policy part {index} must share schema_version and id with part 1."
                )
            versions[part.version] = None
            for rule in part.rules:
                if rule.id in ids:
                    raise PolicyConflict(
                        f"Duplicate rule ID in policy parts {ids[rule.id]} and {index}."
                    )
                ids[rule.id] = index
                rules.append(rule)
            if index > 1:
                try:
                    validate_sections(tuple(rules))
                except PydanticCustomError as exc:
                    raise PolicyConflict(f"Policy part {index}. {exc}") from None
        if first is None:
            raise PolicyConflict("At least one policy document is required.")
        return cls(first.schema_version, first.id, ", ".join(versions), tuple(rules))
