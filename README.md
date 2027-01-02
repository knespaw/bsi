# BSI · AI Agent Security Policy Auditor

BSI is a Python project for checking AI agent configurations against an
organization's security policy. It targets both hosted models and models
running on company hardware. Developers can review a proposed agent before
deployment. Security teams can define the rules and trace each decision
back to the setting and policy clause that produced it.

**Stage I preview.** Validate UTF-8 JSON, TOML and YAML files and audit
declared settings offline. The basic policy checks 13 clauses across
12 domains. No model, network connection or API credentials are required.
Signing, employee authorization and runtime enforcement are planned.

## Try it

Run from the checkout after [setup](#setup-and-launch).

```bash
./scripts/start.sh --help
./scripts/start.sh validate examples/agent.toml
./scripts/start.sh validate examples/policy.yaml --kind policy
./scripts/start.sh audit examples/agent.toml --policy examples/policy.yaml --format json
./scripts/start.sh audit examples/hosted.json --policy examples/policy.yaml -vv
```

The local example passes. The hosted example intentionally fails the model
and network checks and exits with status 1. See the [sample JSON report](examples/report.json)
and [v1 input contract](docs/contracts.md) for rule semantics and limitations.

### Policy files and JSON output

```bash
./scripts/start.sh validate examples/policies --kind policy
./scripts/start.sh audit examples/agent.toml --policy examples/policies -o audit.json
./scripts/start.sh audit examples/agent.toml --policy examples/policies/01-duration.toml examples/policies/02-network.yaml --policy examples/policies/03-budget.json
```

The two audits evaluate the same three rules. Supply the agent path before
`--policy`, or use `--agent` to identify it explicitly in either position.

```bash
./scripts/start.sh audit --policy examples/policies --agent examples/agent.toml
```

All paths immediately following `--policy` belong to the policy list.
A missing or duplicate agent is a usage error (exit 2). The CLI never
guesses which input is the agent.

Use one or more files or directories after `--policy`, or repeat the option.
Directory expansion is nonrecursive and ordered by filename. Keep reports
outside the policy directory because every supported document there is input.
The application imposes no file size, total byte or file count limit.
Each file is parsed in memory. Document structure limits still apply.

Use `-o PATH` or `--output PATH` on `audit` for a JSON copy, independent of
`--format`. Without it, nothing is saved. The parent directory must exist
and support hard links. Existing paths are never overwritten. All completed
decisions can be saved, including violations and missing evidence. Invalid
inputs and policy conflicts stop the audit before writing. A write failure
returns 2 with an OUTPUT_ERROR diagnostic.

See the [composition contract](docs/contracts.md#combining-policy-documents)
and [Stage I review](docs/stage-i-review.md).

### Policy checks and findings

Each section has a unique ID across all policy files. Number its predicates
with positive integers unique across both `when` and `require`. The same
field can be constrained by several sections. For example, a 300-second
minimum and a 600-second maximum are compatible. A 601-second minimum
conflicts with that maximum and stops validation before the audit.

Pin the agent and policy versions, model revision, instruction version,
tools and MCP servers. Use `id@version` for fallback models, adapters and
child models. Unpinned versions, including `latest` and `unknown`, are invalid.
Every audit also inspects inline instructions offline for possible secrets,
prompt injection and unsafe actions. See [coverage and limitations](docs/contracts.md#instruction-inspection).

A failed limit check identifies the section and rule, then gives the safe
comparison, for example `LIM-001#1` and `Expected at most 600, got 601.`
Add a public `message` to a section or predicate for organization guidance.
Treat IDs, versions and these notes as public report data.

### Conditional policies

The [analytics policy](examples/advanced-policy.yaml) allows writes to
development data, restricts production records to selected columns and
requires confidential transfers to use the local primary model.

```bash
./scripts/start.sh audit examples/advanced-agent.yaml --policy examples/advanced-policy.yaml
```

The organization defines the requirements in `advanced-policy.yaml`.
The user submits `advanced-agent.yaml` for evaluation. This offline CLI
accepts both paths from the caller. It does not authenticate the policy issuer.

All 14 checks pass. In a copy of the [agent](examples/advanced-agent.yaml),
change the destination of the second transfer to `remote-backup`. The
`PRIVATE-ROUTE` rule will flag `transfers[1].destination_kind` and exit 1.
See [conditional rule syntax](docs/conditions.md) for missing evidence,
collection matching and examples.

### CLI and logging

Options work before or after a subcommand. Choose one verbosity setting.

| Option | Effect |
| --- | --- |
| `-h`, `--help` | Show global or command help. |
| `--version` | Print the project version at the top level. |
| `-v`, `--verbose` | Include informational events. Use `-vv` for debug details. |
| `-q`, `--quiet` | Only log errors. Results remain on stdout. |
| `--log-level` | Select DEBUG, INFO, WARNING (default) or ERROR. |
| `--format` | Write text (default) or JSON to stdout. |

Logs use JSON Lines on stderr. Each event includes a UTC timestamp with
milliseconds, severity, process and thread names and IDs, source file,
function, line number and message. Class methods include their class name.
Optional context includes command, document kind, format, decision, rule
count and diagnostic reason. Debug events include policy part numbers,
section IDs, decisive rule numbers, safe field paths and status counts. Keep identifiers free of sensitive data.
Redirect stderr separately to retain events in a file.

Exit codes are 0 for valid input or compliance, 1 for policy violations,
2 for invalid input or output errors and 3 for insufficient evidence or no applicable rules.
Validation alone makes no compliance decision.

## Planned workflow

```mermaid
flowchart TD
    A[Agent configuration] --> V[Validate and normalize]
    P[Organization policy] --> V
    V -->|Invalid input| X[Safe diagnostic]
    V -->|Valid input| C[Check policy consistency and schema agreement]
    C -->|Conflict| X
    C -->|Compatible| H[Inspect inline instructions]
    H --> E[Evaluate applicable rules]
    E --> R[CLI and JSON audit report]
    E -->|Compliant| S[Sign configuration attestation]
    E -->|Violation or insufficient evidence| D[Withhold approval]
    S --> U[Authorize use]
    I[Trusted employee and environment attributes] --> U
    U -->|Denied| D
    U -->|Allowed| G[Verify configuration and authorization at launch]
    G -->|Changed, expired or revoked| D
    G -->|Valid| T[Enforce limits during execution]
```

Stage I ends with a local, deterministic report. A passing audit covers
the declarations evaluated under a specific policy. Later stages add
signed approval, employee-specific access decisions, analysis of combined
permissions and a runtime integration that enforces the decision.

## Design documents

- [Repository structure](TREE.md) maps Python packages to their responsibilities.
- [Architecture and UML](docs/architecture.md) covers the object model,
  audit sequence, decision rules and trust boundaries.
- [Control catalog](docs/controls.md) maps all twelve domains to static
  checks, later analysis and runtime evidence.
- [Implementation plan](docs/roadmap.md) defines milestones, acceptance
  tests, risks and [dependency decisions](docs/roadmap.md#dependencies).

## Setup and launch

Use Bash, Git, Make and uv with Python 3.14. From a Git checkout, run
`./scripts/install.sh` to resolve the lockfile, synchronize the environment
including development dependencies and register the Git hook. Setup may
download packages. If pre-commit is missing from PATH, the script installs
pre-commit 4.6.0 as a user-level uv tool.

For an existing checkout, run `uv sync --group dev` after pulling packaging
changes. Select the project's `.venv` interpreter in the IDE. The editable
install resolves `bsi` from `src/bsi` for both the IDE and the test suite.
To check the interpreter, run `uv run --no-sync python -I -c "import bsi; print(bsi.__file__)"`.

Run `./scripts/start.sh` after setup. It launches `python -I -m bsi.main` offline
without syncing packages. Arguments are forwarded unchanged and relative
paths are resolved from the directory where you invoked the launcher.

## Development checks

Use Python 3.14 and the project's uv environment with the dev dependencies
installed (`uv sync --group dev`). Run commands from the repository root.
Make uses the existing environment offline and does not synchronize packages.

| Command | Purpose |
| --- | --- |
| `make lint` | Check Ruff lint rules, import order and formatting without edits. |
| `make format` | Sort imports and apply Black-style formatting at 88 columns. |
| `make typecheck` | Run strict mypy on application code and tests. |
| `make check` | Run both static checks. |
| `make test-unit` | Run unit tests. |
| `make test-integration` | Run integration tests. |
| `make test` | Run all tests and list uncovered lines in `src/bsi` with pytest-cov. |

The integration suite invokes the launcher against the files in [examples](examples).
It compares the complete local report with `report.json`, checks that the
hosted example validates but fails the model and isolation rules, and tests
invalid inputs and unknown revisions on temporary copies. The original
examples stay unchanged.

Mypy rejects untyped functions, bare generics and explicit `Any`. It can
still infer local variable types. Use explicit annotations during development.

With pre-commit on PATH, run `pre-commit run --all-files` to verify both
hooks manually. Both hooks
run on every commit and leave source files unchanged. Ruff scans the project
and mypy checks the entire source tree, including tests.
