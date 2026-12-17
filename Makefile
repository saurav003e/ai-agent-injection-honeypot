.PHONY: check lint format types test diagrams

check: lint types test

lint:
	uv run ruff check honeypot tests
	uv run ruff format --check honeypot tests

format:
	uv run ruff format honeypot tests
	uv run ruff check --fix honeypot tests

types:
	uv run pyright

test:
	uv run pytest --cov

diagrams:
	python docs/images/make_diagrams.py
