"""Verify the common rule contract independently of the policy parser."""

from pathlib import Path

from bsi.application.audit import AuditService, PolicyEngine, RuleResult
from bsi.domain.models import AgentConfiguration
from bsi.domain.rule import Outcome, SecurityRule


class ExampleRule(SecurityRule):
    """Supply an outcome without registering a new engine branch."""

    def _evaluate(self, agent: AgentConfiguration) -> Outcome:
        return Outcome("FAIL", "tools[0].version")


def test_rule_dispatch() -> None:
    """Apply shared scope checks before delegating to an arbitrary subclass."""
    agent: AgentConfiguration = AuditService().validate(
        Path("examples/agent.toml"), AgentConfiguration
    )
    rule: ExampleRule = ExampleRule(id="A", kind="example", severity="high")
    result: RuleResult = PolicyEngine.evaluate_rule(agent, rule)
    assert result.status == "FAIL"
    assert result.field_path == "tools[0].version"
    assert result.reason_code == "EXAMPLE_VIOLATION"
    hosted: ExampleRule = rule.model_copy(update={"scope": "hosted"})
    assert hosted.evaluate(agent) == Outcome("NOT_APPLICABLE", "example")
