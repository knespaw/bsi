# Repository structure

```text
bsi/
├── .gitignore
├── .pre-commit-config.yaml
├── AGENTS.md                             # Repository guidelines
├── Makefile                              # Development commands
├── README.md
├── TREE.md
├── docs/                                 # Design, contracts and roadmap
│   ├── architecture.md
│   ├── conditions.md
│   ├── contracts.md
│   ├── controls.md
│   ├── roadmap.md
│   ├── stage-i-review.md
│   └── reports/                          # Local verification summaries (generated)
├── examples/                             # Agent declarations, policies and expected report
│   ├── advanced-agent.yaml
│   ├── advanced-policy.yaml
│   ├── agent.toml
│   ├── hosted.json
│   ├── policies/                         # Compatible policy parts
│   │   ├── 01-duration.toml
│   │   ├── 02-network.yaml
│   │   └── 03-budget.json
│   ├── policy.yaml
│   └── report.json
├── opis.pdf                              # Course requirements (local)
├── pyproject.toml                        # Package metadata and tool settings
├── scripts/                              # Setup and offline launch
│   ├── install.sh
│   └── start.sh
├── src/
│   ├── bsi/                              # Application package
│   │   ├── __init__.py
│   │   ├── application/                  # Audit orchestration, evaluation and reports
│   │   │   ├── __init__.py
│   │   │   └── audit.py
│   │   ├── domain/                       # Typed configurations, predicates and rules
│   │   │   ├── __init__.py
│   │   │   ├── composition.py
│   │   │   ├── conditions.py
│   │   │   ├── conflicts.py              # Overlap and constraint analysis
│   │   │   ├── inspection.py             # Offline instruction and metadata checks
│   │   │   ├── models.py
│   │   │   ├── policy.py
│   │   │   └── rule.py                   # Shared evaluation contract
│   │   ├── infrastructure/               # File parsing and event logging
│   │   │   ├── __init__.py
│   │   │   ├── events.py
│   │   │   ├── loader.py
│   │   │   └── output.py
│   │   └── main.py                       # CLI entry point
│   └── tests/
│       ├── integration/                  # End-to-end CLI and tooling tests
│       │   ├── test_advanced_audit.py
│       │   ├── test_agent_argument.py
│       │   ├── test_cli.py
│       │   ├── test_example_validation.py
│       │   ├── test_hosted_audit.py
│       │   ├── test_instruction_audit.py
│       │   ├── test_invalid_examples.py
│       │   ├── test_numbered_policy.py
│       │   ├── test_policy_conflict.py
│       │   ├── test_policy_sources.py
│       │   ├── test_start.py
│       │   ├── test_typecheck.py
│       │   ├── test_unknown_revision.py
│       │   └── test_version_contract.py
│       └── unit/                         # Unit tests
│           ├── test_audit.py
│           ├── test_composition.py
│           ├── test_conditions.py
│           ├── test_conflicts.py
│           ├── test_inspection.py
│           ├── test_loader.py
│           ├── test_main.py
│           ├── test_models.py
│           ├── test_output.py
│           ├── test_rule.py
│           ├── test_ruff.py
│           └── test_scripts.py
└── uv.lock                               # Pinned dependencies
```

Local IDE settings, virtual environments, caches and generated reports are omitted.
