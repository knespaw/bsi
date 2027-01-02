"""Bounded consistency checks for overlapping declarative policy sections."""

from dataclasses import dataclass, field
from typing import Self

from pydantic_core import PydanticCustomError

from bsi.domain.conditions import ConditionalRule, Predicate
from bsi.domain.inspection import INSTRUCTION_SECTION
from bsi.domain.models import Record
from bsi.domain.policy import (
    AccountabilityRule,
    AutonomyRule,
    BudgetRule,
    CredentialRule,
    DelegationRule,
    InstructionRule,
    IsolationRule,
    MemoryRule,
    ModelRule,
    ResourceRule,
    Rule,
    TokenRule,
    ToolRule,
    TransferRule,
)


@dataclass(frozen=True, slots=True)
class Atom:
    """One typed comparison, including exact built-in record fields."""

    path: str
    op: str
    value: object

    @classmethod
    def from_predicate(cls, predicate: Predicate) -> Self:
        return cls(predicate.field, predicate.op, predicate.value)


type Branch = tuple[Atom, ...]
type Alternatives = tuple[Branch, ...]


def _exact(group: str, record: Record) -> Branch:
    return tuple(
        Atom(f"{group}.{name}", "eq", getattr(record, name))
        for name in type(record).model_fields
    )


def _requirements(rule: Rule) -> Alternatives:
    """Compile each section to a disjunction of conjunctions."""
    if isinstance(rule, ConditionalRule):
        items: Branch = tuple(Atom.from_predicate(p) for p in rule.require)
        return (items,) if rule.mode == "all" else tuple((p,) for p in items)
    if isinstance(rule, ModelRule):
        return (_exact("model", rule.expected),)
    if isinstance(rule, ToolRule):
        return tuple(_exact("tools", tool) for tool in rule.allowed) or ((),)
    if isinstance(rule, InstructionRule):
        return (
            (
                Atom("instructions.version", "eq", rule.version),
                Atom("instructions.dynamic", "eq", False),
                Atom("instructions.digest", "eq", rule.digest),
            ),
        )
    if isinstance(rule, ResourceRule):
        if not (rule.allowed_ids and rule.environments and rule.resource_kinds):
            return ((),)
        return (
            (
                Atom("resources.id", "in", rule.allowed_ids),
                Atom("resources.environment", "in", rule.environments),
                Atom("resources.kind", "in", rule.resource_kinds),
                Atom("resources.actions", "subset_of", rule.actions),
            ),
        )
    if isinstance(rule, TransferRule):
        if not (rule.allowed_classes and rule.destinations):
            return ((),)
        return (
            (
                Atom("transfers.classification", "in", rule.allowed_classes),
                Atom("transfers.destination", "in", rule.destinations),
            ),
        )
    if isinstance(rule, AutonomyRule):
        return (
            (
                Atom("autonomy.approval_required", "eq", True),
                Atom("autonomy.background", "eq", False),
                Atom("autonomy.max_iterations", "at_most", rule.max_iterations),
            ),
        )
    if isinstance(rule, BudgetRule):
        return ((Atom("limits.max_duration_seconds", "at_most", rule.max_seconds),),)
    if isinstance(rule, TokenRule):
        return (
            (
                Atom("limits.max_total_tokens", "at_most", rule.max_tokens),
                Atom("limits.max_tool_calls", "at_most", rule.max_calls),
            ),
        )
    if isinstance(rule, IsolationRule):
        return (
            (Atom("isolation.sandbox", "eq", True),)
            + (() if rule.allow_network else (Atom("isolation.network", "eq", False),)),
        )
    if isinstance(rule, MemoryRule):
        return (
            (Atom("memory.retention_days", "at_most", rule.max_days),)
            + (() if rule.max_days else (Atom("memory.persistent", "eq", False),)),
        )
    if isinstance(rule, CredentialRule):
        if not rule.allowed_stores:
            return ((),)
        return (
            (
                Atom("credentials.store", "in", rule.allowed_stores),
                Atom("credentials.ttl_seconds", "at_most", rule.max_ttl_seconds),
            ),
        )
    if isinstance(rule, DelegationRule):
        return (
            (
                Atom("delegation.shared_budget", "eq", True),
                Atom("delegation.max_children", "at_most", rule.max_children),
                Atom("delegation.max_depth", "at_most", rule.max_depth),
            ),
        )
    assert isinstance(rule, AccountabilityRule)
    return (
        (
            Atom("accountability.masking", "eq", True),
            Atom("accountability.events", "includes", rule.required_events),
        ),
    )


@dataclass(slots=True)
class Domain:
    """Intersect scalar choices, inclusive bounds and set constraints."""

    choices: set[object] | None = None
    minimum: int = 0
    maximum: int = 2**63 - 1
    constrained: bool = False
    required: set[str] = field(default_factory=set)
    allowed: set[str] | None = None

    def add(self, atom: Atom) -> bool:
        value: object = atom.value
        if atom.op != "eq":
            self.constrained = True
        if atom.op in ("eq", "in"):
            candidates: set[object] = (
                set(value) if atom.op == "in" and isinstance(value, tuple) else {value}
            )
            if self.choices is None:
                self.choices = candidates
            else:
                self.choices.intersection_update(candidates)
            if not self.choices:
                return False
            if atom.op == "eq" and isinstance(value, tuple):
                self.required.update(value)
                self._restrict(value)
        elif isinstance(value, int):
            if atom.op == "at_most":
                self.maximum = min(self.maximum, value)
            else:
                self.minimum = max(self.minimum, value)
        else:
            assert isinstance(value, tuple)
            if atom.op == "includes":
                self.required.update(value)
            else:
                self._restrict(value)
        if self.allowed is not None and not self.required.issubset(self.allowed):
            return False
        if self.choices:
            candidate: object = next(iter(self.choices))
            if isinstance(candidate, int):
                return self.minimum <= candidate <= self.maximum
            if candidate is None:
                return not self.constrained
        return self.minimum <= self.maximum

    def _restrict(self, values: tuple[str, ...]) -> None:
        if self.allowed is None:
            self.allowed = set(values)
        else:
            self.allowed.intersection_update(values)


def _collision(branch: Branch) -> str | None:
    domains: dict[str, Domain] = {}
    for atom in branch:
        if atom.path not in domains:
            domains[atom.path] = Domain()
        if not domains[atom.path].add(atom):
            return atom.path
    return None


@dataclass(slots=True)
class Search:
    """Explore compatible selectors and alternatives with a shared work limit."""

    remaining: int = 250_000

    def check(self, branch: Branch) -> str | None:
        self.remaining -= len(branch) + 1
        if self.remaining < 0:
            raise PydanticCustomError(
                "policy_complexity", "Policy exceeds analysis budget."
            )
        return _collision(branch)

    def verify(self, active: list[tuple[str, Alternatives]]) -> None:
        fixed: Branch = tuple(
            atom for _, choices in active if len(choices) == 1 for atom in choices[0]
        )
        options: list[Alternatives] = [c for _, c in active if len(c) > 1]
        conflict: str | None = None
        pending: list[tuple[int, Branch]] = [(0, fixed)]
        while pending:
            index, current = pending.pop()
            conflict = self.check(current)
            if conflict:
                continue
            if index == len(options):
                return
            for choice in options[index]:
                self.remaining -= len(current) + len(choice)
                if self.remaining < 0:
                    raise PydanticCustomError(
                        "policy_complexity", "Policy exceeds analysis budget."
                    )
                pending.append((index + 1, current + choice))
        names: str = ", ".join(
            name
            for name, choices in active
            if any(atom.path == conflict for branch in choices for atom in branch)
        )
        raise PydanticCustomError(
            "policy_conflict",
            "Conflicting requirements on {path} in sections {names}.",
            {"path": conflict, "names": names},
        )


def validate_sections(rules: tuple[Rule, ...]) -> None:
    """Validate identities and check every satisfiable overlap of selectors."""
    ids: set[str] = set()
    groups: list[tuple[set[str], list[tuple[frozenset[Atom], str, Alternatives]]]] = []
    search: Search = Search()
    for rule in rules:
        if rule.id in ids or rule.id == INSTRUCTION_SECTION:
            raise PydanticCustomError("section_id", "Duplicate or reserved section ID.")
        ids.add(rule.id)
        selectors: set[Atom] = set()
        if rule.scope != "all":
            selectors.add(Atom("model.hosting", "eq", rule.scope))
        if isinstance(rule, ConditionalRule):
            selectors.update(Atom.from_predicate(p) for p in rule.when)
        if search.check(tuple(selectors)):
            raise PydanticCustomError(
                "selector_conflict", "Contradictory section selectors."
            )
        # Selectors decide applicability. They do not impose global constraints.
        choices: Alternatives = _requirements(rule)
        if selectors:
            choices = tuple(
                branch
                for branch in choices
                if search.check(tuple(selectors) + branch) is None
            )
            if not choices:
                raise PydanticCustomError(
                    "selector_conflict",
                    "Section {name} has no requirement compatible with its selectors.",
                    {"name": rule.id},
                )
        fields: set[str] = {atom.path for branch in choices for atom in branch}
        reference: str
        if isinstance(rule, ConditionalRule):
            reference = rule.id + "#" + "/".join(str(p.num) for p in rule.require)
        else:
            reference = f"{rule.id}#{rule.num}"
        entries: list[tuple[frozenset[Atom], str, Alternatives]] = [
            (frozenset(selectors), reference, choices)
        ]
        # Independent sets of requirements never need a selector cross-product.
        for index in reversed(range(len(groups))):
            existing, members = groups[index]
            if not fields.isdisjoint(existing):
                groups.pop(index)
                fields.update(existing)
                entries.extend(members)
        groups.append((fields, entries))

    for _, members in groups:
        contexts: dict[frozenset[Atom], None] = {frozenset(): None}
        for guard, _, _ in members:
            if guard and guard not in contexts:
                for current in tuple(contexts):
                    merged: frozenset[Atom] = current | guard
                    if search.check(tuple(merged)) is None:
                        contexts[merged] = None
        for context in contexts:
            active: list[tuple[str, Alternatives]] = [
                (name, choices) for guard, name, choices in members if guard <= context
            ]
            if active:
                search.verify(active)
