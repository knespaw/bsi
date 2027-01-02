"""Cross-file conflicts must stop evaluation when requirements cannot coexist."""

from pathlib import Path

import pytest

from bsi.application.audit import AuditService
from bsi.domain.composition import PolicyBundle, PolicyConflict
from bsi.domain.policy import SecurityPolicy
from bsi.infrastructure.loader import InputError

PARTS: Path = Path("examples/policies")
DURATION: Path = PARTS / "01-duration.toml"
NETWORK: Path = PARTS / "02-network.yaml"
BUDGET: Path = PARTS / "03-budget.json"


def test_directory_order_and_versions() -> None:
    service: AuditService = AuditService()
    bundle: PolicyBundle = service.load_policy(PARTS)
    assert bundle == service.load_policy([DURATION, NETWORK, BUDGET])
    assert bundle.id == "engineering"
    assert bundle.version == "1.0, 1.1"
    assert [r.id for r in bundle.rules] == ["LIM-001", "ISO-001", "LIM-002"]
    assert service.load_policy([BUDGET, NETWORK]).version == "1.1"


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ('schema_version: "1.0"', 'schema_version: "2.0"', "schema_version"),
        ("engineering", "different", "schema_version and id"),
        ("ISO-001", "LIM-001", "Duplicate rule ID"),
        (
            "isolation.network, op: eq, value: false",
            "limits.max_duration_seconds, op: at_least, value: 601",
            "limits.max_duration_seconds",
        ),
    ],
)
def test_conflicting_parts(tmp_path: Path, old: str, new: str, reason: str) -> None:
    other: Path = tmp_path / "second.yml"
    other.write_text(NETWORK.read_text().replace(old, new))
    with pytest.raises(InputError, match=reason):
        AuditService().load_policy([DURATION, other, tmp_path / "never-read.json"])


@pytest.mark.parametrize(
    ("first", "second", "reason"),
    [
        (DURATION, DURATION, "Duplicate rule ID"),
        (NETWORK, Path("examples/policy.yaml"), "isolation.network"),
        (DURATION, PARTS, "Duplicate rule ID"),
    ],
)
def test_repeated_paths_and_builtins(
    first: Path, second: Path, reason: str, tmp_path: Path
) -> None:
    if second.name == "policy.yaml":
        policy: Path = tmp_path / "baseline.yaml"
        policy.write_text(
            NETWORK.read_text()
            .replace("ISO-001", "OTHER")
            .replace("value: false", "value: true")
        )
        second = policy
    with pytest.raises(InputError, match=reason):
        AuditService().load_policy([first, second])


def test_selector_collision_across_disjoint_scopes(tmp_path: Path) -> None:
    first: Path = tmp_path / "a.yaml"
    second: Path = tmp_path / "b.yaml"
    first.write_text(
        NETWORK.read_text().replace(
            "kind: conditional", "kind: conditional\n    scope: local"
        )
    )
    second.write_text(
        NETWORK.read_text()
        .replace("ISO-001", "ISO-002")
        .replace("require:", "scope: hosted\n    when:")
        + "    require:\n"
        "      - {field: isolation.sandbox, op: eq, value: true, num: 2}\n"
    )
    assert len(AuditService().load_policy(tmp_path).rules) == 2


def test_same_builtin_different_ids(tmp_path: Path) -> None:
    path: Path = tmp_path / "duration.toml"
    path.write_text(DURATION.read_text().replace("LIM-001", "A").replace("600", "601"))
    assert len(AuditService().load_policy([path, DURATION]).rules) == 2


def test_empty_or_mismatched_policy_set() -> None:
    with pytest.raises(PolicyConflict, match="At least one"):
        PolicyBundle.merge([])
    policy: SecurityPolicy = AuditService().validate(DURATION, SecurityPolicy)
    other: SecurityPolicy = policy.model_copy(update={"schema_version": "2.0"})
    with pytest.raises(PolicyConflict, match="schema_version"):
        PolicyBundle.merge([policy, other])
