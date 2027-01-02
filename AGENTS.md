# AGENTS.md


## Overview

This repository implements a vendor-agnostic Python application which verifies and approves (or denies) an 
arbitrary agent configuration checked against a pre-defined organization's policy.

See [README.md](README.md) for additional information. [TREE](TREE.md) presents the whole
repository tree and describes each relevant component. [Makefile](Makefile) contains a set of preferred commands for
managing the project.


## Fundamental Rules

1. Use installed `uv` environment (named `bsi`) for managing the project, running tools, and executing the code.
2. Do not modify the [`.venv`](.venv) directly, or any other generated/third-party files.
3. Add external dependencies only if necessary to achieve the task and always ask first before
doing so; always check if a given dependency is still actively maintained, is compatible with
the current setup, and does not have any known vulnerabilities. Pin all dependencies to a
specific version.
4. Do not send any sensitive data to external sources and do not visit websites that do not
support secure HTTPS connections.
5. Ask first before downloading anything from the web and justify the reason behind it.
6. Do not access any file outside the project directory.
7. Always ask before performing any destructive action (like removing a file and a code dependency).
8. Do not push any git changes on your own.
9. Do not try to elevate your permissions or user privileges in any way.
10. Ask first before changing any configuration file or a pre-defined script.
11. Do not install any external software, tools, etc.
12. Never store secrets, API keys, and any other sensitive data in the code.
13. Avoid logging sensitive data; prefer using masking wherever applicable.
14. Do not refactor the code or restructure the repo unless you are explicitly asked to do so;
do not fix any bugs you may find on your own, report them first.
15. Prefer using pre-defined commands present within the [`Makefile`](Makefile) wherever possible.


## Implementation Guidelines

### Tests

1. Each added/modified functionality needs its own tests that check all possible edge cases.
2. The goal is to reach at least 99% test coverage.
3. Use `pytest` and `pytest-cov` installed with the environment.
4. Tests should be added in the [`src/tests`](src/tests) directory:
   * [`integration`](src/tests/integration) contains full, end-to-end tests; each single test is a separate file;
   * [`unit`](src/tests/unit) contains simple unit tests; each file should contain all unit tests related to a given
   source file it tests.

### Documentation

1. Always add documentation for implemented changes.
2. Documentation should be concise yet informative enough.
3. In case of a complex logic, add examples.
4. Follow Google Python documentation guidelines; remain consistency across the repository.

### Errors

1. Always handle errors explicitly.
2. Each error should carry a message that describes in detail what happened, where, and why.
3. Use relevant error types (`ValueError`, etc.), or define custom ones if necessary.
4. Each `try-except` clause should handle specific errors it expects, while implementing proper fallback logic.
5. All errors - even if they do not break the program - should be always logged.

### Logging

1. Log every meaningful code action, branching decision, or state change.
2. Log messages should be concise and include all relevant data for identification.
3. Use pre-defined logging functionalities and follow the format used.
4. Each log message should be given a proper level; logging cannot influence the overall
performance, e.g., debug log messages should not be constructed and introduce redundant
overhead if a higher log level is enabled (info, warn, etc.).

### Performance

1. Correctness is a priority, but performance should not be neglected.
2. Avoid redundant allocations and unnecessary copies if possible.
3. Use asynchronous Python where it is possible and introduce meaningful gains.

### Code Style

1. Use concise and informative naming.
2. Follow idiomatic Python conventions.
3. Avoid redundant abstractions and overengineering unless there is a valid case for it.
4. Avoid multi-level inheritance or inheriting from multiple classes if possible.
5. Each Python source file should contain implementation of a specific feature only (for example, logging); group 
source files that are closely located into packages.
6. Prefer using `pydantic` for defining classes and managing data.
7. [`main.py`](src/bsi/main.py) should be the entrypoint of the application; other features should be implemented
inside the [`src/bsi`](src/bsi) in their respective subdirectories.

### Typing and lints

1. Use `mypy` for type checking.
2. Each object, variable, function, method, class, etc. should use explicit typing.
3. Use type aliases for complex types, but prefer keeping everything simple - if types become too complex, it may be 
a sign that refactoring is needed.
4. `Any` is not a valid type (unless it comes from a third-party API).
5. Non-specific collections types (like `list` instead of `list[str]`) are not valid types (unless they come from a
third-party API).
6. Use `ruff` for code formatting, sorting imports, and running linters.


## Agent Behavior

1. Read [AGENTS.md](AGENTS.md).
2. Inspect relevant files before editing.
3. Prepare an implementation plan; ask for clarification if instructions are unclear or contradicting.
4. Decide if anything you need requires a user's approval.
5. Implement the required change; implement only what was requested, do not produce unnecessary changes.
6. Add or update tests and documentation.
7. Run the relevant checks.
8. Summarize changes, tests, and limitations; report any found bugs; suggest possible improvements
if you are convinced they should be implemented.
9. After implementing a change, generate a standalone concise HTML summary graphic. Show what changed,
why, and the verification result. Save it under [docs/reports](docs/reports) and link in the final
response.
10. Do not "think" or "remember," but always check and verify information you provide. You are not only responsible
for implementing required changes, but also for verifying the correctness of information you rely on.
