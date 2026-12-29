# Repository structure

| Path | Responsibility |
| --- | --- |
| [src/bsi/main.py](src/bsi/main.py) | CLI entry point and process exit codes. |
| [src/bsi/domain](src/bsi/domain) | Immutable configuration models and policy clauses. |
| [src/bsi/application](src/bsi/application) | Validation, audit orchestration, evaluation and reports. |
| [src/bsi/infrastructure](src/bsi/infrastructure) | Local document parsing and structured logging. |
| [src/tests/unit](src/tests/unit) | Isolated checks of application behavior and development tooling. |
| [src/tests/integration](src/tests/integration) | Launcher, example audits and tool integration tests. |
| [examples](examples) | Local and hosted agent declarations, policy and expected local report. |
| [docs](docs) | Contracts, controls, architecture and roadmap. |
| [scripts](scripts) | Environment setup and launch scripts. |
| [Makefile](Makefile) | Development checks and tests. |
| [pyproject.toml](pyproject.toml) | Package metadata, dependencies and tool configuration. |
| [uv.lock](uv.lock) | Resolved dependency versions. |
