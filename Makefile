.PHONY: help install-deps format lint test test-contract example schema

help: ## Show this help
	@egrep -h '\s##\s' $(MAKEFILE_LIST) | sort | \
	awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-21s\033[0m %s\n", $$1, $$2}'

install-deps: ## Install python dependencies for development
	uv sync --dev --extra server --extra qr

format: ## Format the code according to the standards
	uv run ruff check --fix .
	uv run ruff format .

lint: ## Run ruff lint checks
	uv run ruff check .

example: ## Run offline example dry-run conversions
	uv run subio convert example/config.toml --dry-run
	uv run subio convert example/config.singbox-nodes.toml --dry-run

schema: ## Regenerate the SubIO v2 node JSON schema
	uv run python -m subio_v2.adapters.subio.schema schemas/subio-node-v2.schema.json

test: ## Run the full pytest test suite
	uv run python -m pytest tests/

test-contract: ## Run contract tests
	uv run python -m pytest -m contract tests/
