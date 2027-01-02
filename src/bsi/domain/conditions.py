"""Typed policy comparisons over a bounded set of public declaration fields."""

from collections.abc import Mapping
from functools import cached_property
from typing import ClassVar, Literal, Self, get_args, get_origin

from pydantic import Field, model_validator

from bsi.domain.models import (
    Accountability,
    AgentConfiguration,
    Autonomy,
    Classification,
    Count,
    Credential,
    Delegation,
    Instructions,
    Isolation,
    Limits,
    MCPServer,
    Memory,
    Model,
    Record,
    Resource,
    Tool,
    Transfer,
)
from bsi.domain.rule import Outcome, SecurityRule

type Operand = str | Count | bool | tuple[str, ...]
type Context = dict[str, Record]

_SINGLE: dict[str, type[Record]] = {
    "model": Model,
    "instructions": Instructions,
    "autonomy": Autonomy,
    "limits": Limits,
    "isolation": Isolation,
    "memory": Memory,
    "delegation": Delegation,
    "accountability": Accountability,
}
_MANY: dict[str, type[Record]] = {
    "tools": Tool,
    "mcp_servers": MCPServer,
    "resources": Resource,
    "credentials": Credential,
    "transfers": Transfer,
}


class Predicate(Record):
    """Select one public leaf, with no expressions or arbitrary attribute paths."""

    field: str
    op: Literal["eq", "in", "at_most", "at_least", "subset_of", "includes"]
    value: Operand

    @model_validator(mode="after")
    def check_operand(self) -> Self:
        """Reject unknown fields and operator/type mismatches at policy load time."""
        group, _, name = self.field.partition(".")
        model: type[Record] | None = _SINGLE.get(group) or _MANY.get(group)
        if self.field in ("instructions.text", "credentials.reference"):
            raise ValueError("This field contains private data.")
        if self.field == "instructions.sections":
            annotation: object = tuple[str, ...]
        elif self.field == "transfers.classification":
            annotation = Classification
        elif self.field == "transfers.destination_kind":
            annotation = Literal["model", "fallback", "tool", "mcp"]
        elif model and name in model.model_fields:
            annotation = model.model_fields[name].annotation
            if (
                type(None) in get_args(annotation)
                or self.field == "limits.max_duration_seconds"
            ):
                annotation = get_args(annotation)[0]
        else:
            raise ValueError("Unsupported policy field.")
        if annotation is Count:
            valid: bool = (
                self.op in ("eq", "at_most", "at_least") and type(self.value) is int
            )
        elif annotation is bool:
            valid = self.op == "eq" and type(self.value) is bool
        elif get_origin(annotation) is tuple:
            valid = self.op in ("subset_of", "includes") and isinstance(
                self.value, tuple
            )
            annotation = get_args(annotation)[0]
        else:
            valid = (self.op == "eq" and isinstance(self.value, str)) or (
                self.op == "in" and isinstance(self.value, tuple)
            )
        if self.op in ("in", "includes") and not self.value:
            raise ValueError("Membership tests require at least one candidate.")
        if not valid:
            raise ValueError("Operator or operand incompatible with field.")
        choices: tuple[object, ...] = get_args(
            getattr(annotation, "__value__", annotation)
        )
        values: tuple[object, ...] = (
            self.value if isinstance(self.value, tuple) else (self.value,)
        )
        if (
            choices
            and all(isinstance(v, str) for v in choices)
            and not set(values).issubset(choices)
        ):
            raise ValueError("Unknown enumerated value.")
        return self

    def matches(self, context: Context, derived: dict[str, Operand]) -> bool | None:
        """Return unknown for missing declarations, preserving false and zero."""
        group, _, name = self.field.partition(".")
        actual: object = (
            derived[self.field]
            if self.field in derived
            else getattr(context[group], name)
        )
        if actual is None or (
            actual == "unknown"
            and self.field in ("model.revision", "limits.max_duration_seconds")
        ):
            return None
        if self.op == "eq":
            return actual == self.value
        if isinstance(self.value, tuple):
            if self.op == "in":
                return actual in self.value
            assert isinstance(actual, tuple)
            if self.op == "includes":
                return set(self.value).issubset(actual)
            return set(actual).issubset(self.value)
        assert isinstance(actual, int) and isinstance(self.value, int)
        return actual <= self.value if self.op == "at_most" else actual >= self.value


class ConditionalRule(SecurityRule):
    """Evaluate every matching entity independently against the same requirements."""

    repeatable: ClassVar[bool] = True
    kind: Literal["conditional"]
    when: tuple[Predicate, ...] = Field(default=(), max_length=16)
    require: tuple[Predicate, ...] = Field(min_length=1, max_length=16)
    mode: Literal["all", "any"] = "all"

    @property
    def checked_fields(self) -> frozenset[str]:
        """Both selectors and requirements reserve a field across policy files."""
        return frozenset(p.field for p in (*self.when, *self.require))

    @cached_property
    def collection(self) -> str | None:
        """Allow one repeated group per rule to avoid accidental cross-products."""
        groups: set[str] = {
            p.field.partition(".")[0] for p in (*self.when, *self.require)
        }
        targets: set[str] = groups.intersection(_MANY)
        if len(targets) > 1:
            raise ValueError("A condition may range over only one collection.")
        return next(iter(targets), None)

    @model_validator(mode="after")
    def validate_collection(self) -> Self:
        """Resolve the target once and reject ambiguous collections at load time."""
        _ = self.collection
        return self

    def model_copy(
        self, *, update: Mapping[str, object] | None = None, deep: bool = False
    ) -> Self:
        """Discard the copied cache if the new predicates can change the target."""
        copy: Self = super().model_copy(update=update, deep=deep)
        if update and ("when" in update or "require" in update):
            copy.__dict__.pop("collection", None)
        return copy

    def _evaluate_entity(
        self, context: Context, derived: dict[str, Operand]
    ) -> Outcome:
        """Apply selectors, then requirements, to a single entity."""
        unknown: str | None = None
        for predicate in self.when:
            result: bool | None = predicate.matches(context, derived)
            if result is False:
                return "NOT_APPLICABLE", predicate.field
            if result is None:
                unknown = predicate.field
        if unknown:
            return "UNKNOWN", unknown
        for predicate in self.require:
            result = predicate.matches(context, derived)
            if result is None:
                unknown = predicate.field
            elif self.mode == "all" and not result:
                return "FAIL", predicate.field
            elif self.mode == "any" and result:
                return "PASS", predicate.field
        if unknown:
            return "UNKNOWN", unknown
        return ("PASS" if self.mode == "all" else "FAIL"), self.require[0].field

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        """Keep the first decisive path. Never expose a field value in findings."""
        context: Context = {key: getattr(agent, key) for key in _SINGLE}
        derived: dict[str, Operand] = {}
        if any(p.field == "instructions.sections" for p in (*self.when, *self.require)):
            derived["instructions.sections"] = tuple(
                line.lstrip("#").strip()
                for line in agent.instructions.text.splitlines()
                if line.startswith("#") and line.lstrip("#").startswith(" ")
            )
        target: str | None = self.collection
        if target is None:
            return self._evaluate_entity(context, derived)
        rows: tuple[Record, ...] | None = getattr(agent, target)
        if rows is None:
            return "UNKNOWN", target
        sources: dict[str, str] = {}
        kinds: dict[str, str] = {}
        if target == "transfers":
            sources = {r.id: r.classification for r in agent.resources}
            kinds = {t.id: t.kind for t in agent.tools}
            kinds[agent.model.id] = "model"
        outcome: Outcome = ("NOT_APPLICABLE", target)
        for index, row in enumerate(rows):
            context[target] = row
            if isinstance(row, Transfer):
                derived["transfers.classification"] = sources[row.source]
                derived["transfers.destination_kind"] = kinds.get(
                    row.destination, "fallback"
                )
            status, path = self._evaluate_entity(context, derived)
            if path.startswith(target + "."):
                path = f"{target}[{index}].{path.split('.')[1]}"
            if status == "FAIL":
                return status, path
            if status == "UNKNOWN" or (
                status == "PASS" and outcome[0] == "NOT_APPLICABLE"
            ):
                outcome = status, path
        return outcome
