"""Validate MCP server references and unique fallback identifiers."""

from pathlib import Path

import pytest

from bsi.application.audit import AuditService
from bsi.domain.models import AgentConfiguration
from bsi.infrastructure.loader import InputError


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("server_id: database", "server_id: missing"),
        ("kind: mcp", "kind: tool"),
        ("server_id: database", ""),
        ("[remote-backup]", "[analyst-model]"),
        ("[remote-backup]", "[remote-backup, remote-backup]"),
        ("[remote-backup]", "[]"),
        ('version: "2.0.1"', 'version: "2.0.1"\n    artifact_digest: wrong'),
        ("max_cost_usd_cents: 50", "max_cost_usd_cents: 1.2"),
    ],
)
def test_invalid_declaration(tmp_path: Path, old: str, new: str) -> None:
    source: str = Path("examples/advanced-agent.yaml").read_text()
    assert old in source
    path: Path = tmp_path / "agent.yaml"
    path.write_text(source.replace(old, new))
    with pytest.raises(InputError):
        AuditService().validate(path, AgentConfiguration)


def test_duplicate_servers() -> None:
    agent: AgentConfiguration = AuditService().validate(
        Path("examples/advanced-agent.yaml"), AgentConfiguration
    )
    assert agent.mcp_servers
    with pytest.raises(ValueError, match="Duplicate MCP"):
        AgentConfiguration.model_validate_json(
            agent.model_copy(
                update={"mcp_servers": agent.mcp_servers * 2}
            ).model_dump_json()
        )


@pytest.mark.parametrize(
    "filename", ["agent.toml", "hosted.json", "advanced-agent.yaml"]
)
def test_agent_round_trip(filename: str) -> None:
    """Preserve all typed declarations when serializing to the common JSON schema."""
    agent: AgentConfiguration = AuditService().validate(
        Path("examples") / filename, AgentConfiguration
    )
    assert AgentConfiguration.model_validate_json(agent.model_dump_json()) == agent
