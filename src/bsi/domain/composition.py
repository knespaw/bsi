"""Combine independently validated policy documents without overriding rules."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Self

from bsi.domain.policy import Rule, SecurityPolicy


class PolicyConflict(ValueError):
    """A safe diagnostic about incompatible policy parts."""


@dataclass(frozen=True, slots=True)
class PolicyBundle:
    """Preserve file order and all distinct policy revisions for reporting."""

    id: str
    version: str
    rules: tuple[Rule, ...]

    @classmethod
    def merge(cls, parts: Iterable[SecurityPolicy]) -> Self:
        """Reject the first cross-file collision before reading another document."""
        first: SecurityPolicy | None = None
        versions: dict[str, None] = {}
        ids: dict[str, int] = {}
        owners: dict[str, int] = {}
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
                for field in sorted(rule.checked_fields):
                    owner: int = owners.setdefault(field, index)
                    if owner != index:
                        raise PolicyConflict(
                            f"Policy parts {owner} and {index} both check {field}."
                        )
                rules.append(rule)
        if first is None:
            raise PolicyConflict("At least one policy document is required.")
        return cls(first.id, ", ".join(versions), tuple(rules))
