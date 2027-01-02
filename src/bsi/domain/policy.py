"""Typed, declarative checks. Policy files cannot execute expressions."""

from hashlib import sha256
from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, model_validator

from bsi.domain.conditions import ConditionalRule
from bsi.domain.models import (
    AgentConfiguration,
    Classification,
    Count,
    Identifier,
    Model,
    Record,
    Tool,
)
from bsi.domain.rule import Outcome, SecurityRule


class ModelRule(SecurityRule):
    kind: Literal["model"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        f"model.{name}" for name in Model.model_fields
    )
    expected: Model

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.model.revision == "unknown":
            return self._outcome(None)
        return self._outcome(agent.model == self.expected)


class InstructionRule(SecurityRule):
    kind: Literal["instructions"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"instructions.version", "instructions.dynamic", "instructions.text"}
    )
    version: str
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.instructions.version == self.version
            and not agent.instructions.dynamic
            and sha256(agent.instructions.text.encode()).hexdigest() == self.digest
        )


class ToolRule(SecurityRule):
    kind: Literal["tools"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        f"tools.{name}" for name in Tool.model_fields
    )
    allowed: tuple[Tool, ...]

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(set(agent.tools).issubset(self.allowed))


class ResourceRule(SecurityRule):
    kind: Literal["resources"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"resources.id", "resources.environment", "resources.kind", "resources.actions"}
    )
    allowed_ids: tuple[Identifier, ...]
    environments: tuple[str, ...]
    resource_kinds: tuple[str, ...]
    actions: tuple[str, ...]

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            all(
                r.id in self.allowed_ids
                and r.environment in self.environments
                and r.kind in self.resource_kinds
                and set(r.actions).issubset(self.actions)
                for r in agent.resources
            )
        )


class TransferRule(SecurityRule):
    kind: Literal["transfers"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"transfers.classification", "transfers.destination"}
    )
    allowed_classes: tuple[Classification, ...]
    destinations: tuple[Identifier, ...]

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        sources: dict[str, str] = {r.id: r.classification for r in agent.resources}
        return self._outcome(
            all(
                sources[t.source] in self.allowed_classes
                and t.destination in self.destinations
                for t in agent.transfers
            )
        )


class AutonomyRule(SecurityRule):
    kind: Literal["autonomy"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"autonomy.approval_required", "autonomy.background", "autonomy.max_iterations"}
    )
    max_iterations: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.autonomy.approval_required
            and not agent.autonomy.background
            and agent.autonomy.max_iterations <= self.max_iterations
        )


class BudgetRule(SecurityRule):
    kind: Literal["max_duration"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"limits.max_duration_seconds"}
    )
    max_seconds: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        duration: int | Literal["unknown"] = agent.limits.max_duration_seconds
        return self._outcome(
            None if duration == "unknown" else duration <= self.max_seconds
        )


class TokenRule(SecurityRule):
    kind: Literal["budget"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"limits.max_total_tokens", "limits.max_tool_calls"}
    )
    max_tokens: Count
    max_calls: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.limits.max_total_tokens <= self.max_tokens
            and agent.limits.max_tool_calls <= self.max_calls
        )


class IsolationRule(SecurityRule):
    kind: Literal["isolation"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"isolation.sandbox", "isolation.network"}
    )
    allow_network: bool

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.isolation.sandbox
            and (self.allow_network or not agent.isolation.network)
        )


class MemoryRule(SecurityRule):
    kind: Literal["memory"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"memory.retention_days", "memory.persistent"}
    )
    max_days: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.memory.retention_days <= self.max_days
            and (not agent.memory.persistent or self.max_days > 0)
        )


class CredentialRule(SecurityRule):
    kind: Literal["credentials"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"credentials.store", "credentials.ttl_seconds"}
    )
    allowed_stores: tuple[Identifier, ...]
    max_ttl_seconds: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            all(
                c.store in self.allowed_stores and c.ttl_seconds <= self.max_ttl_seconds
                for c in agent.credentials
            )
        )


class DelegationRule(SecurityRule):
    kind: Literal["delegation"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"delegation.shared_budget", "delegation.max_children", "delegation.max_depth"}
    )
    max_children: Count
    max_depth: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.delegation.shared_budget
            and agent.delegation.max_children <= self.max_children
            and agent.delegation.max_depth <= self.max_depth
        )


class AccountabilityRule(SecurityRule):
    kind: Literal["accountability"]
    checked_fields: ClassVar[frozenset[str]] = frozenset(
        {"accountability.masking", "accountability.events"}
    )
    required_events: tuple[str, ...]

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.accountability.masking
            and set(self.required_events).issubset(agent.accountability.events)
        )


type Rule = Annotated[
    ModelRule
    | InstructionRule
    | ToolRule
    | ResourceRule
    | TransferRule
    | AutonomyRule
    | BudgetRule
    | TokenRule
    | IsolationRule
    | MemoryRule
    | CredentialRule
    | DelegationRule
    | AccountabilityRule
    | ConditionalRule,
    Field(discriminator="kind"),
]


class SecurityPolicy(Record):
    """One unambiguous set of checks per hosting scope."""

    schema_version: Literal["1.0"]
    id: Identifier
    version: Identifier
    rules: tuple[Rule, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_rules(self) -> Self:
        ids: set[str] = set()
        scopes: set[tuple[str, str]] = set()
        for rule in self.rules:
            if rule.id in ids:
                raise ValueError("Duplicate rule identifier.")
            ids.add(rule.id)
            if rule.repeatable:
                continue
            for scope in ("hosted", "local"):
                if rule.scope in ("all", scope):
                    if (rule.kind, scope) in scopes:
                        raise ValueError("Overlapping policy clauses.")
                    scopes.add((rule.kind, scope))
        return self
