"""Immutable version-one declarations shared by all document formats."""

from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from bsi.domain.inspection import public_text

_VERSION = (
    r"(?:v?[0-9]{1,12}(?:\.[0-9]{1,12}){0,3}|"
    r"[0-9]{4}-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12][0-9]|3[01]))?|"
    r"(?:sha256:)?[a-f0-9]{64})"
)
type ExactVersion = Annotated[str, Field(pattern=rf"^{_VERSION}$")]
type PinnedReference = Annotated[
    str, Field(pattern=rf"^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,63}}@{_VERSION}$")
]
type PublicMessage = Annotated[str, Field(max_length=240), AfterValidator(public_text)]
type Identifier = Annotated[
    str,
    Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"),
    AfterValidator(public_text),
]
type Count = Annotated[int, Field(ge=0, le=2**63 - 1)]
type Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type Hosting = Literal["local", "hosted"]
type Classification = Literal["public", "internal", "confidential", "restricted"]


class Record(BaseModel):
    """Reject undeclared settings and type coercion throughout the contract."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        str_min_length=1,
        hide_input_in_errors=True,
    )


class Model(Record):
    hosting: Hosting
    provider: Identifier
    id: Identifier
    revision: ExactVersion
    endpoint: str
    region: str
    fallbacks: tuple[PinnedReference, ...]
    allowed_classes: tuple[Classification, ...] | None = None
    retention_days: Count | None = None
    training_allowed: bool | None = None
    context_tokens: Count | None = None
    max_generation_tokens: Count | None = None
    artifact_source: str | None = None
    weights_format: str | None = None
    weights_digest: Digest | None = None
    engine_version: ExactVersion | None = None
    adapters: tuple[PinnedReference, ...] | None = None
    custom_code: bool | None = None


class Instructions(Record):
    version: ExactVersion
    text: str = Field(repr=False)
    dynamic: bool
    source: str | None = None
    hierarchy: tuple[str, ...] | None = None
    allow_overrides: bool | None = None
    template: Identifier | None = None
    variables: tuple[str, ...] | None = None
    external_files: tuple[str, ...] | None = None


class MCPServer(Record):
    """A pinned server declaration, independent of the tools it exposes."""

    id: Identifier
    version: ExactVersion
    publisher: Identifier
    transport: Literal["stdio", "streamable-http", "sse"]
    endpoint: str
    authentication: Identifier
    scopes: tuple[str, ...]
    dynamic_discovery: bool
    artifact_digest: Digest | None = None


class Tool(Record):
    id: Identifier
    version: ExactVersion
    kind: Literal["tool", "mcp"]
    approval_required: bool
    server_id: Identifier | None = None
    publisher: Identifier | None = None
    artifact_digest: Digest | None = None
    schema_digest: Digest | None = None
    allowed_arguments: tuple[str, ...] | None = None
    max_calls: Count | None = None
    timeout_seconds: Count | None = None


class Resource(Record):
    id: Identifier
    kind: str
    environment: str
    classification: Classification
    actions: tuple[str, ...]
    schemas: tuple[str, ...] | None = None
    tables: tuple[str, ...] | None = None
    columns: tuple[str, ...] | None = None
    max_rows: Count | None = None
    allow_export: bool | None = None


class Transfer(Record):
    source: Identifier
    destination: Identifier


class Autonomy(Record):
    background: bool
    approval_required: bool
    max_iterations: Count
    planning: bool | None = None
    scheduling: bool | None = None
    max_retries: Count | None = None
    install_software: bool | None = None
    self_modification: bool | None = None


class Limits(Record):
    max_duration_seconds: Count | Literal["unknown"]
    max_total_tokens: Count
    max_tool_calls: Count
    max_input_tokens: Count | None = None
    max_output_tokens: Count | None = None
    max_cost_usd_cents: Count | None = None
    daily_cost_usd_cents: Count | None = None
    max_parallel_tasks: Count | None = None
    cpu_millicores: Count | None = None
    ram_mib: Count | None = None
    gpu_count: Count | None = None
    max_inbound_bytes: Count | None = None
    max_outbound_bytes: Count | None = None


class Isolation(Record):
    sandbox: bool
    network: bool
    domains: tuple[str, ...] | None = None
    workspace_only: bool | None = None
    devices: tuple[str, ...] | None = None
    process_execution: bool | None = None
    environment_variables: tuple[str, ...] | None = None
    privileged: bool | None = None
    cross_user_access: bool | None = None
    runtime: Identifier | None = None


class Memory(Record):
    persistent: bool
    retention_days: Count
    shared: bool | None = None
    location: str | None = None
    project_isolated: bool | None = None
    allowed_classes: tuple[Classification, ...] | None = None
    allow_export: bool | None = None
    encrypted: bool | None = None


class Credential(Record):
    store: Identifier
    reference: str = Field(repr=False)
    ttl_seconds: Count
    scopes: tuple[str, ...] | None = None
    authentication: Identifier | None = None
    separate_identity: bool | None = None


class Delegation(Record):
    max_children: Count
    max_depth: Count
    shared_budget: bool
    child_models: tuple[PinnedReference, ...] | None = None
    inherit_restrictions: bool | None = None
    share_memory: bool | None = None
    share_credentials: bool | None = None
    allowed_classes: tuple[Classification, ...] | None = None


class Accountability(Record):
    masking: bool
    events: tuple[str, ...]
    retention_days: Count | None = None
    integrity_protected: bool | None = None
    identifiers: tuple[str, ...] | None = None


class AgentConfiguration(Record):
    """Require an explicit declaration for every security domain."""

    schema_version: Literal["1.0"]
    version: ExactVersion
    agent_id: Identifier
    model: Model
    instructions: Instructions
    mcp_servers: tuple[MCPServer, ...] | None = None
    tools: tuple[Tool, ...]
    resources: tuple[Resource, ...]
    transfers: tuple[Transfer, ...]
    autonomy: Autonomy
    limits: Limits
    isolation: Isolation
    memory: Memory
    credentials: tuple[Credential, ...]
    delegation: Delegation
    accountability: Accountability

    @model_validator(mode="after")
    def check_references(self) -> Self:
        """Reject ambiguous identities and unresolved transfer endpoints."""
        sources: set[str] = {r.id for r in self.resources}
        targets: set[str] = {self.model.id, *(t.id for t in self.tools)}
        if len(sources | targets) != len(self.resources) + len(self.tools) + 1:
            raise ValueError("Duplicate capability identifier.")
        servers: set[str] = {server.id for server in self.mcp_servers or ()}
        if len(servers) != len(self.mcp_servers or ()):
            raise ValueError("Duplicate MCP server identifier.")
        for tool in self.tools:
            if tool.server_id is not None:
                if tool.kind != "mcp" or tool.server_id not in servers:
                    raise ValueError("Invalid MCP server reference.")
            elif tool.kind == "mcp":
                raise ValueError("An MCP tool must identify its declared server.")
        for reference in self.model.fallbacks:
            fallback: str = reference.partition("@")[0]
            if fallback in sources or fallback in targets:
                raise ValueError("Ambiguous fallback identifier.")
            targets.add(fallback)
        for transfer in self.transfers:
            if transfer.source not in sources or transfer.destination not in targets:
                raise ValueError("Unknown transfer endpoint.")
        return self
