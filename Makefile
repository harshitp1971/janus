# Janus — common developer tasks. Run `make help`.
VENV := .venv
PY   := $(VENV)/bin/python
PIP  := $(VENV)/bin/pip

.DEFAULT_GOAL := help
.PHONY: help setup test test-fast lint bench clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN{FS=":.*?## "}{printf "  %-10s %s\n", $$1, $$2}'

setup: ## Create .venv and install runtime + dev dependencies
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt
	$(PIP) install -r requirements-dev.txt

test: ## Run the full test suite
	$(PY) -m pytest -q

test-fast: ## Run tests, skipping slow lab/wordlist tests
	$(PY) -m pytest -q -m "not slow"

lint: ## Lint with ruff
	$(PY) -m ruff check .

bench: ## Score detectors vs the offline labs (seed a run dir first)
	./janus bench runs/local --lab local-oauth-01

clean: ## Remove caches and build artifacts
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache
