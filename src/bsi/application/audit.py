"""Offline evaluation and deterministic, redacted audit findings."""

import logging
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from bsi.domain.composition import PolicyBundle, PolicyConflict
from bsi.domain.conditions import ConditionalRule
from bsi.domain.inspection import (
    CATEGORIES,
    INSTRUCTION_FIELD,
    INSTRUCTION_SECTION,
    inspect_instructions,
)
from bsi.domain.models import AgentConfiguration, Record
from bsi.domain.policy import SecurityPolicy
from bsi.domain.rule import BuiltinRule, Outcome, SecurityRule, Status
from bsi.infrastructure.events import LOGGER, event
from bsi.infrastructure.loader import DocumentLoader, InputError, policy_files

type Decision = Literal["COMPLIANT", "NON_COMPLIANT", "INDETERMINATE"]

_EXIT_CODES: Final[dict[Decision, int]] = {
    "COMPLIANT": 0,
    "NON_COMPLIANT": 1,
    "INDETERMINATE": 3,
}

NO_REMEDIATION: Final[str] = "NONE"
PROVIDE_EVIDENCE: Final[str] = "PROVIDE_EVIDENCE"
ADJUST_FIELD: Final[str] = "ADJUST_{field}"
REVIEW_RULE: Final[str] = "REVIEW_{kind}"
REMOVE_RISK: Final[str] = "REMOVE_{category}"

# Reason, remediation and public message for each non-failure status.
_STATUS_DEFAULTS: Final[dict[Status, tuple[str, str, str]]] = {
    "PASS": ("SATISFIED", NO_REMEDIATION, "Requirement satisfied."),
    "NOT_APPLICABLE": ("SCOPE_MISMATCH", NO_REMEDIATION, "Section does not apply."),
    "UNKNOWN": ("MISSING_EVIDENCE", PROVIDE_EVIDENCE, "Missing evidence for {path}."),
}
_FAILURE_REASONS: Final[dict[str, str]] = {"max_duration": "DURATION_EXCEEDED"}
_VIOLATION_CODE: Final[str] = "{kind}_VIOLATION"
_VIOLATION_MESSAGE: Final[str] = "{path} violates the policy."
_NO_ALTERNATIVE: Final[str] = "No alternative satisfied the policy."
_RISK_MESSAGE: Final[str] = "Review instructions for possible {category}."

_VERSION_HINT: Final[str] = "Provide an exact version, date revision or SHA-256 digest."
_FIELD_HINTS: Final[dict[str, str]] = {
    "version": _VERSION_HINT,
    "revision": _VERSION_HINT,
    "engine_version": _VERSION_HINT,
    "num": "Provide a positive integer unique within the section.",
    "message": "Use a public single-line literal up to 240 characters.",
}
_PUBLIC_ERRORS: Final[frozenset[str]] = frozenset(
    {
        "policy_conflict",
        "section_id",
        "policy_complexity",
        "selector_conflict",
        "rule_number",
    }
)


class RuleResult(Record):
    rule_id: str
    severity: str
    status: Status
    field_path: str
    reason_code: str
    num: int | None
    remediation_code: str
    message: str


class AuditReport(Record):
    schema_version: Literal["1.0"] = "1.0"
    agent_id: str
    agent_version: str
    policy_id: str
    policy_version: str
    decision: Decision
    results: tuple[RuleResult, ...]

    @property
    def exit_code(self) -> int:
        return _EXIT_CODES[self.decision]

    def render(self, output: str) -> str:
        """Keep all diagnostics off the report channel."""
        if output == "json":
            return self.model_dump_json(indent=2)
        return "\n".join(
            [
                f"{self.agent_id} {self.agent_version} / "
                f"{self.policy_id} {self.policy_version}",
                *(
                    f"{r.rule_id}#{r.num or '-'} {r.severity} {r.status} "
                    f"{r.field_path} {r.reason_code} {r.remediation_code} {r.message}"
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
        outcome: Outcome = rule.evaluate(agent)
        status, path = outcome.status, outcome.path
        number: int | None = rule.num if isinstance(rule, BuiltinRule) else outcome.num
        remediation: str
        message: str
        reason: str
        if status == "FAIL":
            kind: str = rule.kind.upper()
            reason = _FAILURE_REASONS.get(rule.kind) or _VIOLATION_CODE.format(
                kind=kind
            )
            remediation = (
                ADJUST_FIELD.format(field=path.rpartition(".")[2].upper())
                if outcome.detail
                else REVIEW_RULE.format(kind=kind)
            )
            message = _VIOLATION_MESSAGE.format(path=path)
            if isinstance(rule, ConditionalRule) and rule.mode == "any":
                message = f"{_NO_ALTERNATIVE} {message}"
            if outcome.detail:
                message += " " + outcome.detail
            for note in (rule.message, outcome.message):
                if note:
                    message += " " + note
        else:
            reason, remediation, template = _STATUS_DEFAULTS[status]
            message = template.format(path=path)
        event(
            logging.DEBUG,
            "Rule evaluated",
            component=PolicyEngine,
            kind=rule.kind,
            decision=status,
            section=rule.id,
            num=number,
            field_path=path,
            reason=reason,
        )
        return RuleResult(
            rule_id=rule.id,
            severity=rule.severity,
            status=status,
            field_path=path,
            reason_code=reason,
            num=number,
            remediation_code=remediation,
            message=message,
        )

    def evaluate(
        self, agent: AgentConfiguration, policy: SecurityPolicy | PolicyBundle
    ) -> AuditReport:
        if agent.schema_version != policy.schema_version:
            raise InputError("Agent and policy schema_version must match.")
        findings: tuple[str, ...] = inspect_instructions(agent.instructions.text)
        event(
            logging.INFO,
            "Instructions inspected",
            component=type(self),
            count=len(findings),
        )
        alerts: list[RuleResult] = []
        for category in findings:
            num: int = CATEGORIES.index(category) + 1
            event(
                logging.DEBUG,
                "Instruction risk detected",
                component=type(self),
                section=INSTRUCTION_SECTION,
                num=num,
                reason=category,
                field_path=INSTRUCTION_FIELD,
            )
            alerts.append(
                RuleResult(
                    rule_id=INSTRUCTION_SECTION,
                    num=num,
                    severity="critical",
                    status="FAIL",
                    field_path=INSTRUCTION_FIELD,
                    reason_code=category,
                    remediation_code=REMOVE_RISK.format(category=category),
                    message=_RISK_MESSAGE.format(
                        category=category.lower().replace("_", " ")
                    ),
                )
            )
        results: tuple[RuleResult, ...] = tuple(alerts) + tuple(
            self.evaluate_rule(agent, rule) for rule in policy.rules
        )
        statuses: set[Status] = {r.status for r in results}
        if LOGGER.isEnabledFor(logging.DEBUG):
            for status in sorted(statuses):
                event(
                    logging.DEBUG,
                    "Audit status count",
                    component=type(self),
                    decision=status,
                    count=sum(r.status == status for r in results),
                )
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
            agent_version=agent.version,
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
            detail: str = (
                first["msg"]
                if first["type"] in _PUBLIC_ERRORS
                else "Check the v1 schema."
            )
            leaf: int | str = location[-1] if location else ""
            if isinstance(leaf, str) and leaf in _FIELD_HINTS:
                if len(location) > 1:
                    field += f".{leaf}"
                detail = _FIELD_HINTS[leaf]
            raise InputError(
                f"Invalid {kind} {field} ({first['type']}). {detail}"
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
                    part: SecurityPolicy = self.validate(path, SecurityPolicy)
                    event(
                        logging.DEBUG,
                        "Policy part validated",
                        component=type(self),
                        part=index,
                        count=len(part.rules),
                    )
                    yield part
                except InputError as exc:
                    raise InputError(f"Policy part {index}. {exc}") from None

        try:
            bundle: PolicyBundle = PolicyBundle.merge(documents())
            event(
                logging.INFO,
                "Policy consistency checked",
                component=type(self),
                count=len(bundle.rules),
            )
            return bundle
        except PolicyConflict as exc:
            raise InputError(str(exc)) from None

    def audit(self, agent: Path, policy: Path | Sequence[Path]) -> AuditReport:
        return self.engine.evaluate(
            self.validate(agent, AgentConfiguration), self.load_policy(policy)
        )
