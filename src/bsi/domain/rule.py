"""Common evaluation contract for built-in and conditional policy clauses."""

from abc import ABC, abstractmethod
from typing import ClassVar, Final, Literal, final

from bsi.domain.models import AgentConfiguration, Hosting, Identifier, Record

type Status = Literal["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"]
type Outcome = tuple[Status, str]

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
    repeatable: ClassVar[bool] = False

    @final
    def evaluate(self, agent: AgentConfiguration) -> Outcome:
        """Return a status and safe field path for one policy clause."""
        if self.scope not in ("all", agent.model.hosting):
            return "NOT_APPLICABLE", self.field_path
        return self._evaluate(agent)

    @property
    def field_path(self) -> str:
        """Return the default path before any entity has been selected."""
        return _FIELD_PATHS.get(self.kind, self.kind)

    def _outcome(self, passed: bool | None) -> Outcome:
        """Translate a simple check into a finding without exposing its value."""
        status: Status = "UNKNOWN" if passed is None else "PASS" if passed else "FAIL"
        return status, self.field_path

    @abstractmethod
    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        """Evaluate a configuration already matched to the hosting scope."""
