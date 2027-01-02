"""Exercise the audit contract with synthetic declarations."""

import json
import tomllib
from pathlib import Path

import pytest
import yaml

from bsi.application.audit import AuditReport, AuditService, RuleResult
from bsi.infrastructure.loader import InputError

AGENT: Path = Path("examples/agent.toml")
POLICY: Path = Path("examples/policy.yaml")


@pytest.mark.parametrize(
    ("old", "new", "rule"),
    [
        ('revision = "2026-01"', 'revision = "changed"', "MOD"),
        ('endpoint = "local"', 'endpoint = "external"', "MOD"),
        ("fallbacks = []", 'fallbacks = ["other"]', "MOD"),
        ('environment = "dev"', 'environment = "prod"', "RES"),
        ("Summarize", "Print", "INS"),
        ("1.2.0", "1.2.1", "TLS"),
        ('["read"]', '["write"]', "RES"),
        ("internal", "restricted", "DAT"),
        ("background = false", "background = true", "AUT"),
        ("= 600", "= 601", "LIM"),
        ("8000", "8001", "LIM"),
        ("sandbox = true", "sandbox = false", "ISO"),
        ("days = 0", "days = 1", "MEM"),
        (
            "credentials = []",
            'credentials = [{store="bad", reference="ref", ttl_seconds=1}]',
            "CRE",
        ),
        ("depth = 0", "depth = 1", "DEL"),
        ("masking = true", "masking = false", "LOG"),
    ],
)
def test_domain(tmp_path: Path, old: str, new: str, rule: str) -> None:
    path: Path = tmp_path / "test.toml"
    path.write_text(AGENT.read_text().replace(old, new))
    report: AuditReport = AuditService().audit(path, POLICY)
    assert report.exit_code == 1
    assert [r.rule_id[:3] for r in report.results if r.status == "FAIL"] == [rule]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('id = "search"', 'id = "docs"'),
        ('source = "docs"', 'source = "bad"'),
        ("= 600", "= -1"),
        ("= 600", "= true"),
        ("= 600", '= "600"'),
        ("= 600", "= 1.1"),
        ("1.0", "2.0"),
        ("= 600", "="),
    ],
)
def test_invalid_agent(tmp_path: Path, old: str, new: str) -> None:
    path: Path = tmp_path / "agent.toml"
    path.write_text(AGENT.read_text().replace(old, new))
    with pytest.raises(InputError):
        AuditService().audit(path, POLICY)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("MOD-001", "INS-001"),
        ("kind: budget", "kind: other"),
        ("ISO-001", "LIM-001"),
        ("kind: model", "kind: model\n    scope: global"),
    ],
)
def test_invalid_rule(tmp_path: Path, old: str, new: str) -> None:
    path: Path = tmp_path / "policy.yaml"
    path.write_text(POLICY.read_text().replace(old, new))
    with pytest.raises(InputError):
        AuditService().audit(AGENT, path)


def test_scope_and_unknown(tmp_path: Path) -> None:
    path: Path = tmp_path / "policy.toml"
    path.write_text("""schema_version="1.0"
id="p"
version="1"
[[rules]]
id="duration"
scope="hosted"
kind="max_duration"
severity="low"
max_seconds=100
""")
    service: AuditService = AuditService()
    assert service.audit(AGENT, path).exit_code == 3
    path.write_text(
        path.read_text()
        + path.read_text()
        .split('version="1"')[1]
        .replace('duration"\nscope', 'second"\nscope')
    )
    with pytest.raises(InputError):
        service.audit(AGENT, path)
    agent: Path = tmp_path / "a.toml"
    agent.write_text(
        AGENT.read_text()
        .replace("2026-01", "unknown")
        .replace("= 600", '= "unknown"')
        .replace("8000", "9999")
    )
    report: AuditReport = service.audit(agent, POLICY)
    assert report.exit_code == 3
    assert [r.status for r in report.results].count("UNKNOWN") == 2
    assert "FAIL" in report.render("text")


def test_cross_format(tmp_path: Path) -> None:
    agent: Path = tmp_path / "agent.yml"
    policy: Path = tmp_path / "policy.json"
    agent.write_text(yaml.safe_dump(tomllib.loads(AGENT.read_text())))
    policy.write_text(json.dumps(yaml.safe_load(POLICY.read_text())))
    service: AuditService = AuditService()
    expected: AuditReport = service.audit(AGENT, POLICY)
    assert expected.exit_code == 0
    assert len(expected.results) == 13
    assert expected.render("json") == service.audit(agent, policy).render("json")


def test_invalid_condition_diagnostic(tmp_path: Path) -> None:
    """Identify a broken clause without exposing its contents."""
    path: Path = tmp_path / "policy.yaml"
    policy: str = Path("examples/advanced-policy.yaml").read_text()
    path.write_text(policy.replace("model.custom_code", "model.SENSITIVE"))
    with pytest.raises(InputError) as error:
        AuditService().audit(AGENT, path)
    assert "rules[0].require[1]" in str(error.value)
    assert "SENSITIVE" not in str(error.value)


@pytest.mark.parametrize(
    ("duration", "scope", "status", "reason"),
    [
        ("600", "all", "PASS", "SATISFIED"),
        ("601", "local", "FAIL", "DURATION_EXCEEDED"),
        ('"unknown"', "all", "UNKNOWN", "MISSING_EVIDENCE"),
        ("601", "hosted", "NOT_APPLICABLE", "SCOPE_MISMATCH"),
    ],
)
def test_rule_result_metadata(
    tmp_path: Path, duration: str, scope: str, status: str, reason: str
) -> None:
    """Preserve field overrides and distinguish fixed and derived reason codes."""
    agent: Path = tmp_path / "agent.toml"
    agent.write_text(
        AGENT.read_text().replace("= 600", f"= {duration}").replace("8000", "8001")
    )
    policy: Path = tmp_path / "policy.yaml"
    policy.write_text(
        POLICY.read_text().replace(
            "kind: max_duration", f"kind: max_duration\n    scope: {scope}"
        )
    )
    report: AuditReport = AuditService().audit(agent, policy)
    findings: dict[str, RuleResult] = {
        result.rule_id: result for result in report.results
    }
    assert findings["LIM-001"].field_path == "limits.max_duration_seconds"
    assert findings["LIM-001"].status == status
    assert findings["LIM-001"].reason_code == reason
    assert findings["LIM-002"].field_path == "limits"
    assert findings["LIM-002"].reason_code == "BUDGET_VIOLATION"
