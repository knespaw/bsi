# bsi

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

Mypy rejects untyped functions, bare generics and explicit `Any`. It can
still infer local variable types. Use explicit annotations during development.

With the pre-commit CLI on PATH, run `pre-commit install` once per clone.
Run `pre-commit run --all-files` to verify both hooks manually. Both hooks
run on every commit and leave source files unchanged. Ruff scans the project
and mypy checks the entire source tree, including tests.
