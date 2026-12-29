RUN := uv run --offline --no-sync

.PHONY: check lint format typecheck test-unit test-integration test

check: lint typecheck

lint:
	$(RUN) ruff check .
	$(RUN) ruff format --check .

format:
	$(RUN) ruff check --select I --fix .
	$(RUN) ruff format .

typecheck:
	$(RUN) mypy src

test-unit:
	$(RUN) pytest src/tests/unit

test-integration:
	$(RUN) pytest src/tests/integration

test:
	$(RUN) pytest --cov=src/bsi --cov-report=term-missing src/tests
