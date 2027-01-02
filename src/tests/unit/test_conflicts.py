"""Compare complete sets of constraints before evaluating an agent."""

import json
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from bsi.domain.conflicts import Atom, Search
from bsi.domain.policy import SecurityPolicy

type Item = tuple[str, str, object]


def section(
    name: str, *items: Item, mode: str = "all", when: tuple[Item, ...] = ()
) -> dict[str, object]:
    def predicates(values: tuple[Item, ...], start: int) -> list[dict[str, object]]:
        return [
            dict(num=i, field=f, op=o, value=v)
            for i, (f, o, v) in enumerate(values, start)
        ]

    return dict(
        id=name,
        kind="conditional",
        severity="high",
        mode=mode,
        when=predicates(when, 1),
        require=predicates(items, len(when) + 1),
    )


def policy(*sections: dict[str, object]) -> SecurityPolicy:
    return SecurityPolicy.model_validate_json(
        json.dumps(dict(schema_version="1.0", id="policy", version="2", rules=sections))
    )


DURATION: str = "limits.max_duration_seconds"
NETWORK: Item = ("isolation.network", "eq", False)
HOSTED: Item = ("model.hosting", "eq", "hosted")
LOCAL: Item = ("model.hosting", "eq", "local")
REGION: str = "model.region"


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ((DURATION, "at_most", 10), (DURATION, "at_least", 11)),
        ((DURATION, "eq", 10), (DURATION, "at_least", 11)),
        (
            ("resources.actions", "includes", ["write"]),
            ("resources.actions", "subset_of", ["read"]),
        ),
        (LOCAL, HOSTED),
    ],
)
def test_incompatible(left: Item, right: Item) -> None:
    with pytest.raises(ValidationError, match="policy_conflict"):
        policy(section("A", left, right))
    with pytest.raises(ValidationError, match="policy_conflict"):
        policy(section("A", left), section("B", right))
    policy(section("A", left, right, mode="any"))


def test_joint_intersection() -> None:
    a, b, c = (section(key, (REGION, "in", list(key))) for key in ("ab", "bc", "ac"))
    policy(a, b)
    with pytest.raises(ValidationError, match="policy_conflict"):
        policy(a, b, c)


def test_alternatives() -> None:
    either: dict[str, object] = section("A", NETWORK, LOCAL, mode="any")
    policy(either, section("B", HOSTED))
    with pytest.raises(ValidationError, match="policy_conflict"):
        policy(either, section("B", HOSTED, ("isolation.network", "eq", True)))


def test_guards() -> None:
    a: dict[str, object] = section("A", NETWORK, when=(LOCAL,))
    yes: Item = ("isolation.network", "eq", True)
    policy(a, section("B", yes, when=(HOSTED,)))
    with pytest.raises(ValidationError, match="policy_conflict"):
        policy(a, section("B", yes, when=((REGION, "eq", "eu"),)))
    for rule in (
        section("A", NETWORK, when=(HOSTED, LOCAL)),
        section("B", HOSTED, when=(LOCAL,)),
    ):
        with pytest.raises(ValidationError, match="selector_conflict"):
            policy(rule)


def test_complexity_budget() -> None:
    with pytest.raises(ValueError, match="budget"):
        Search(0).check(())
    with pytest.raises(ValueError, match="budget"):
        Search(1).verify([("A", ((Atom(REGION, "eq", "us"),), ()))])


def test_empty_allowlists() -> None:
    doc = yaml.safe_load(Path("examples/policy.yaml").read_text())
    for item in doc["rules"]:
        for name in ("allowed", "allowed_ids", "destinations", "allowed_stores"):
            if name in item:
                item[name] = []
    SecurityPolicy.model_validate_json(json.dumps(doc))
