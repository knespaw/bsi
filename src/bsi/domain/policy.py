"""Typed, declarative checks. Policy files cannot execute expressions."""

from hashlib import sha256
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from bsi.domain.conditions import ConditionalRule
from bsi.domain.models import (
    AgentConfiguration,
    Classification,
    Count,
    ExactVersion,
    Identifier,
    Model,
    Record,
    Tool,
)
from bsi.domain.rule import BuiltinRule, Outcome


class ModelRule(BuiltinRule):
    kind: Literal["model"]
    expected: Model

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.model.revision != self.expected.revision:
            return Outcome(
                "FAIL",
                "model.revision",
                self.num,
                f"Expected exactly {self.expected.revision}, "
                f"got {agent.model.revision}.",
            )
        return self._outcome(agent.model == self.expected)


class InstructionRule(BuiltinRule):
    kind: Literal["instructions"]
    version: ExactVersion
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.instructions.version != self.version:
            return Outcome(
                "FAIL",
                "instructions.version",
                self.num,
                f"Expected exactly {self.version}, got {agent.instructions.version}.",
            )
        return self._outcome(
            not agent.instructions.dynamic
            and sha256(agent.instructions.text.encode()).hexdigest() == self.digest
        )


class ToolRule(BuiltinRule):
    kind: Literal["tools"]
    allowed: tuple[Tool, ...]

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(set(agent.tools).issubset(self.allowed))


class ResourceRule(BuiltinRule):
    kind: Literal["resources"]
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


class TransferRule(BuiltinRule):
    kind: Literal["transfers"]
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


class AutonomyRule(BuiltinRule):
    kind: Literal["autonomy"]
    max_iterations: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.autonomy.max_iterations > self.max_iterations:
            return self._limit(
                "autonomy.max_iterations",
                agent.autonomy.max_iterations,
                self.max_iterations,
            )
        return self._outcome(
            agent.autonomy.approval_required and not agent.autonomy.background
        )


class BudgetRule(BuiltinRule):
    kind: Literal["max_duration"]
    max_seconds: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.limits.max_duration_seconds == "unknown":
            return self._outcome(None)
        if agent.limits.max_duration_seconds > self.max_seconds:
            return self._limit(
                "limits.max_duration_seconds",
                agent.limits.max_duration_seconds,
                self.max_seconds,
            )
        return self._outcome(True)


class TokenRule(BuiltinRule):
    kind: Literal["budget"]
    max_tokens: Count
    max_calls: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.limits.max_total_tokens > self.max_tokens:
            return self._limit(
                "limits.max_total_tokens",
                agent.limits.max_total_tokens,
                self.max_tokens,
            )
        if agent.limits.max_tool_calls > self.max_calls:
            return self._limit(
                "limits.max_tool_calls", agent.limits.max_tool_calls, self.max_calls
            )
        return self._outcome(True)


class IsolationRule(BuiltinRule):
    kind: Literal["isolation"]
    allow_network: bool

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return self._outcome(
            agent.isolation.sandbox
            and (self.allow_network or not agent.isolation.network)
        )


class MemoryRule(BuiltinRule):
    kind: Literal["memory"]
    max_days: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.memory.retention_days > self.max_days:
            return self._limit(
                "memory.retention_days", agent.memory.retention_days, self.max_days
            )
        return self._outcome(not agent.memory.persistent or self.max_days > 0)


class CredentialRule(BuiltinRule):
    kind: Literal["credentials"]
    allowed_stores: tuple[Identifier, ...]
    max_ttl_seconds: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        for index, credential in enumerate(agent.credentials):
            if credential.ttl_seconds > self.max_ttl_seconds:
                return self._limit(
                    f"credentials[{index}].ttl_seconds",
                    credential.ttl_seconds,
                    self.max_ttl_seconds,
                )
            if credential.store not in self.allowed_stores:
                return self._outcome(False)
        return self._outcome(True)


class DelegationRule(BuiltinRule):
    kind: Literal["delegation"]
    max_children: Count
    max_depth: Count

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        if agent.delegation.max_children > self.max_children:
            return self._limit(
                "delegation.max_children",
                agent.delegation.max_children,
                self.max_children,
            )
        if agent.delegation.max_depth > self.max_depth:
            return self._limit(
                "delegation.max_depth", agent.delegation.max_depth, self.max_depth
            )
        return self._outcome(agent.delegation.shared_budget)


class AccountabilityRule(BuiltinRule):
    kind: Literal["accountability"]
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
    version: ExactVersion
    rules: tuple[Rule, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_rules(self) -> Self:
        from bsi.domain.conflicts import validate_sections

        validate_sections(self.rules)
        return self
