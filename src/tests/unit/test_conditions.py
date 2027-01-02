"""Policy typing, three-valued predicates and per-entity evaluation."""

import json
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from bsi.application.audit import AuditReport, AuditService
from bsi.domain.conditions import ConditionalRule, Predicate
from bsi.domain.models import AgentConfiguration
from bsi.domain.policy import SecurityPolicy

AGENT: Path = Path("examples/advanced-agent.yaml")
POLICY: Path = Path("examples/advanced-policy.yaml")


@pytest.mark.parametrize(
    ("field", "op", "value"),
    [
        ("model.hosting", "in", []),
        ("resources.actions", "includes", []),
        ("instructions.text", "eq", "hidden"),
        ("credentials.reference", "in", ["hidden"]),
        ("model.__class__", "eq", "hidden"),
        ("model.id.extra", "eq", "fake"),
        ("model.training_allowed", "eq", 0),
        ("limits.max_total_tokens", "at_most", True),
        ("limits.max_total_tokens", "at_most", -1),
        ("resources.actions", "includes", "read"),
        ("tools.version", "at_least", 1),
        ("model.hosting", "eq", "cloud"),
        ("transfers.classification", "in", ["personal"]),
        ("memory.allowed_classes", "includes", ["personal"]),
        ("mcp_servers.transport", "eq", "ftp"),
        ("transfers.destination_kind", "eq", "agent"),
        ("model.revision", "regex", "test"),
    ],
)
def test_bad_predicate(field: str, op: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Predicate.model_validate_json(json.dumps(dict(field=field, op=op, value=value)))


@pytest.mark.parametrize(
    ("before", "after", "rule", "path"),
    [
        ("custom_code: false", "custom_code: true", "MODEL-LOCAL", "model.custom_code"),
        ("# Scope", "# Missing", "PROMPT", "instructions.sections"),
        ("2.0.1", "2.1.1", "MCP", "mcp_servers[0].version"),
        (
            "timeout_seconds: 10",
            "timeout_seconds: 11",
            "QUERY",
            "tools[0].timeout_seconds",
        ),
        (
            "actions: [read]",
            "actions: [read, write]",
            "PROD-READ",
            "resources[1].actions",
        ),
        (
            "destination: analyst-model",
            "destination: remote-backup",
            "PRIVATE-ROUTE",
            "transfers[1].destination_kind",
        ),
        (
            "destination: analyst-model",
            "destination: query",
            "PRIVATE-ROUTE",
            "transfers[1].destination_kind",
        ),
        (
            "install_software: false",
            "install_software: true",
            "AUTONOMY",
            "autonomy.install_software",
        ),
        ("cents: 50", "cents: 51", "LIMITS", "limits.max_cost_usd_cents"),
        ("privileged: false", "privileged: true", "NETWORK", "isolation.privileged"),
        ("encrypted: true", "encrypted: false", "MEMORY", "memory.persistent"),
        (
            "separate_identity: true",
            "separate_identity: false",
            "CREDENTIALS",
            "credentials[0].separate_identity",
        ),
        (
            "share_credentials: false",
            "share_credentials: true",
            "CHILDREN",
            "delegation.share_credentials",
        ),
        (
            "retention_days: 90",
            "retention_days: 89",
            "HISTORY",
            "accountability.retention_days",
        ),
    ],
)
def test_violations(
    tmp_path: Path, before: str, after: str, rule: str, path: str
) -> None:
    agent: Path = tmp_path / "agent.yaml"
    agent.write_text(AGENT.read_text().replace(before, after))
    report: AuditReport = AuditService().audit(agent, POLICY)
    assert report.exit_code == 1
    assert [
        (r.rule_id, r.field_path) for r in report.results if r.status == "FAIL"
    ] == [(rule, path)]


def test_unknown_evidence_and_selectors() -> None:
    agent: AgentConfiguration = AuditService().validate(
        Path("examples/agent.toml"), AgentConfiguration
    )
    policy: SecurityPolicy = AuditService().validate(POLICY, SecurityPolicy)
    report: AuditReport = AuditService().engine.evaluate(agent, policy)
    assert report.exit_code == 3
    assert report.results[2].status == "UNKNOWN"
    assert report.results[4].status == "NOT_APPLICABLE"
    assert report.results[9].status == "PASS"
    assert report.results[10].status == "NOT_APPLICABLE"


def test_when_unknown_and_require_any() -> None:
    agent: AgentConfiguration = AuditService().validate(AGENT, AgentConfiguration)
    unknown: Predicate = Predicate(
        field="limits.max_input_tokens", op="at_most", value=10
    )
    passed: Predicate = Predicate(field="model.hosting", op="eq", value="local")
    failed: Predicate = Predicate(field="model.hosting", op="eq", value="hosted")
    rule: ConditionalRule = ConditionalRule(
        id="A", kind="conditional", severity="high", when=(unknown,), require=(passed,)
    )
    assert rule.evaluate(agent) == ("UNKNOWN", unknown.field)
    assert (
        rule.model_copy(update={"when": (unknown, failed)}).evaluate(agent)[0]
        == "NOT_APPLICABLE"
    )
    for mode, right, expected in [
        ("any", passed, "PASS"),
        ("any", failed, "UNKNOWN"),
        ("all", passed, "UNKNOWN"),
        ("all", failed, "FAIL"),
    ]:
        variant: ConditionalRule = rule.model_copy(
            update={"when": (), "require": (unknown, right), "mode": mode}
        )
        assert variant.evaluate(agent)[0] == expected


@pytest.mark.parametrize(
    "fields", [[], ["tools.id", "resources.id"], ["tools.id"] * 17]
)
def test_invalid_rule(fields: list[str]) -> None:
    with pytest.raises(ValidationError):
        ConditionalRule.model_validate_json(
            json.dumps(
                {
                    "kind": "conditional",
                    "severity": "critical",
                    "id": "A",
                    "require": [dict(field=f, op="eq", value="a") for f in fields],
                }
            )
        )


def test_json_and_toml(tmp_path: Path) -> None:
    agent: Path = tmp_path / "agent.json"
    agent.write_text(json.dumps(yaml.safe_load(AGENT.read_text())))
    policy: Path = tmp_path / "policy.toml"
    policy.write_text("""schema_version = "1.0"
id = "test"
version = "1.0"
[[rules]]
id = "duration"
kind = "conditional"
severity = "medium"
require = [{field = "limits.max_duration_seconds", op = "eq", value = 600}]
""")
    assert AuditService().audit(agent, policy).exit_code == 0


def test_cached_collection_on_copy() -> None:
    """Changing either predicate set must discard the previous collection."""
    selector: Predicate = Predicate(field="tools.kind", op="eq", value="mcp")
    requirement: Predicate = Predicate(field="isolation.sandbox", op="eq", value=True)
    rule: ConditionalRule = ConditionalRule(
        id="A",
        severity="high",
        kind="conditional",
        when=(selector,),
        require=(requirement,),
    )
    assert rule.collection == "tools"
    assert "collection" not in rule.model_dump()
    single: ConditionalRule = rule.model_copy(update={"when": ()})
    assert single.collection is None
    resource: Predicate = Predicate(field="resources.max_rows", op="at_most", value=100)
    changed: ConditionalRule = single.model_copy(update={"require": (resource,)})
    assert changed.collection == "resources"
    assert rule.collection == "tools"
