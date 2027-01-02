"""Common evaluation contract for built-in and conditional policy clauses."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Annotated, Final, Literal, final

from pydantic import Field

from bsi.domain.models import (
    AgentConfiguration,
    Hosting,
    Identifier,
    PublicMessage,
    Record,
)

type Status = Literal["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"]
type RuleNumber = Annotated[int, Field(gt=0, le=2**31 - 1)]


@dataclass(frozen=True, slots=True)
class Outcome:
    """One decisive check with optional public evidence."""

    status: Status
    path: str
    num: int | None = None
    detail: str = ""
    message: str | None = None


_FIELD_PATHS: Final[dict[str, str]] = {
    "max_duration": "limits.max_duration_seconds",
    "budget": "limits",
}


class SecurityRule(Record, ABC):
    """Apply hosting scope consistently before evaluating any clause."""

    id: Identifier
    kind: str
    severity: Literal["low", "medium", "high", "critical"]
    scope: Hosting | Literal["all"] = "all"
    message: PublicMessage | None = None

    @final
    def evaluate(self, agent: AgentConfiguration) -> Outcome:
        """Return a status and safe field path for one policy clause."""
        if self.scope not in ("all", agent.model.hosting):
            return Outcome("NOT_APPLICABLE", self.field_path)
        return self._evaluate(agent)

    @property
    def field_path(self) -> str:
        """Return the default path before any entity has been selected."""
        return _FIELD_PATHS.get(self.kind, self.kind)

    def _outcome(self, passed: bool | None) -> Outcome:
        """Translate a simple check into a finding without exposing its value."""
        status: Status = "UNKNOWN" if passed is None else "PASS" if passed else "FAIL"
        return Outcome(status, self.field_path)

    @abstractmethod
    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        """Evaluate a configuration already matched to the hosting scope."""


class BuiltinRule(SecurityRule):
    """A built-in section has exactly one numbered check."""

    num: RuleNumber = 1

    def _limit(self, path: str, actual: int, maximum: int) -> Outcome:
        return Outcome(
            "FAIL", path, self.num, f"Expected at most {maximum}, got {actual}."
        )
