"""Offline evaluation and deterministic, value-free audit findings."""

import logging
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from bsi.domain.composition import PolicyBundle, PolicyConflict
from bsi.domain.models import AgentConfiguration, Record
from bsi.domain.policy import SecurityPolicy
from bsi.domain.rule import SecurityRule, Status
from bsi.infrastructure.events import event
from bsi.infrastructure.loader import DocumentLoader, InputError, policy_files

type Decision = Literal["COMPLIANT", "NON_COMPLIANT", "INDETERMINATE"]

_STATUS_REASONS: Final[dict[Status, str]] = {
    "PASS": "SATISFIED",
    "NOT_APPLICABLE": "SCOPE_MISMATCH",
    "UNKNOWN": "MISSING_EVIDENCE",
}
_FAILURE_REASONS: Final[dict[str, str]] = {"max_duration": "DURATION_EXCEEDED"}


class RuleResult(Record):
    rule_id: str
    severity: str
    status: Status
    field_path: str
    reason_code: str


class AuditReport(Record):
    schema_version: Literal["1.0"] = "1.0"
    agent_id: str
    policy_id: str
    policy_version: str
    decision: Decision
    results: tuple[RuleResult, ...]

    @property
    def exit_code(self) -> int:
        return {"COMPLIANT": 0, "NON_COMPLIANT": 1, "INDETERMINATE": 3}[self.decision]

    def render(self, output: str) -> str:
        """Keep all diagnostics off the report channel."""
        if output == "json":
            return self.model_dump_json(indent=2)
        return "\n".join(
            [
                f"{self.agent_id} / {self.policy_id} {self.policy_version}",
                *(
                    f"{r.rule_id} {r.severity} {r.status} "
                    f"{r.field_path} {r.reason_code}"
                    for r in self.results
                ),
                self.decision,
            ]
        )


class PolicyEngine:
    """Evaluate every clause. Missing evidence takes precedence over failures."""

    @staticmethod
    def evaluate_rule(agent: AgentConfiguration, rule: SecurityRule) -> RuleResult:
        """Resolve the field and reason, deriving violation codes only on failure."""
        status, path = rule.evaluate(agent)
        reason: str
        if status == "FAIL":
            reason = _FAILURE_REASONS.get(rule.kind) or f"{rule.kind.upper()}_VIOLATION"
        else:
            reason = _STATUS_REASONS[status]
        event(
            logging.DEBUG,
            "Rule evaluated",
            component=PolicyEngine,
            kind=rule.kind,
            decision=status,
        )
        return RuleResult(
            rule_id=rule.id,
            severity=rule.severity,
            status=status,
            field_path=path,
            reason_code=reason,
        )

    def evaluate(
        self, agent: AgentConfiguration, policy: SecurityPolicy | PolicyBundle
    ) -> AuditReport:
        results: tuple[RuleResult, ...] = tuple(
            self.evaluate_rule(agent, rule) for rule in policy.rules
        )
        statuses: set[Status] = {r.status for r in results}
        decision: Decision
        if "UNKNOWN" in statuses or statuses == {"NOT_APPLICABLE"}:
            decision = "INDETERMINATE"
        elif "FAIL" in statuses:
            decision = "NON_COMPLIANT"
        else:
            decision = "COMPLIANT"
        event(
            logging.INFO if decision == "COMPLIANT" else logging.WARNING,
            "Audit completed",
            component=type(self),
            decision=decision,
            count=len(results),
        )
        return AuditReport(
            agent_id=agent.agent_id,
            policy_id=policy.id,
            policy_version=policy.version,
            decision=decision,
            results=results,
        )


class AuditService:
    """Apply identical validation at the CLI and programmatic boundaries."""

    def __init__(self) -> None:
        self.loader: DocumentLoader = DocumentLoader()
        self.engine: PolicyEngine = PolicyEngine()

    def validate[T: (AgentConfiguration, SecurityPolicy)](
        self, path: Path, model: type[T]
    ) -> T:
        kind: str = "agent" if model is AgentConfiguration else "policy"
        try:
            document: T = model.model_validate_json(self.loader.read(path))
        except InputError as exc:
            raise InputError(f"Invalid {kind}. {exc}") from None
        except ValidationError as exc:
            first = exc.errors(include_input=False, include_context=False)[0]
            location: tuple[int | str, ...] = first["loc"]
            field: str = (
                str(location[0])
                if location and location[0] in model.model_fields
                else "document"
            )
            if len(location) > 1 and isinstance(location[1], int):
                field += f"[{location[1]}]"
            if (
                len(location) >= 5
                and location[2] == "conditional"
                and location[3] in ("when", "require")
                and isinstance(location[4], int)
            ):
                field += f".{location[3]}[{location[4]}]"
            raise InputError(
                f"Invalid {kind} {field} ({first['type']}). Check the v1 schema."
            ) from None
        event(logging.INFO, "Document validated", component=type(self), kind=kind)
        return document

    def load_policy(self, sources: Path | Sequence[Path]) -> PolicyBundle:
        """Validate all declarations and stop on the first conflicting policy part."""
        paths: Iterator[Path] = policy_files(
            [sources] if isinstance(sources, Path) else sources
        )

        def documents() -> Iterator[SecurityPolicy]:
            for index, path in enumerate(paths, start=1):
                try:
                    yield self.validate(path, SecurityPolicy)
                except InputError as exc:
                    raise InputError(f"Policy part {index}. {exc}") from None

        try:
            return PolicyBundle.merge(documents())
        except PolicyConflict as exc:
            raise InputError(str(exc)) from None

    def audit(self, agent: Path, policy: Path | Sequence[Path]) -> AuditReport:
        return self.engine.evaluate(
            self.validate(agent, AgentConfiguration), self.load_policy(policy)
        )
