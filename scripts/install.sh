#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

uv lock
uv sync --locked --group dev

if command -v pre-commit >/dev/null 2>&1; then
    pre-commit install
else
    uv tool install pre-commit==4.6.0
    tool_bin="$(uv tool dir --bin)"
    "$tool_bin/pre-commit" install
fi
