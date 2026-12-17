# Contributing

Thanks for helping. Two things matter most: the data must stay trustworthy, and the tool
must stay harmless. Every change is reviewed with both in mind.

## Setup

```bash
uv sync --all-extras
make check        # lint, format check, strict types, tests with 100% branch coverage
```

## Rules for changes

- **Payloads stay benign.** Pull requests that make a canary request, collect or do
  anything beyond one GET to the beacon will be closed. See [ETHICS.md](ETHICS.md).
- **Privacy is tested.** If you touch request handling, keep the tests proving no raw IP
  reaches storage passing, and add to them for any new header or field.
- **Coverage stays at 100%.** Add a test for every behaviour change, and a regression
  test for every bug fix.
- **Types stay strict.** `pyright` runs in strict mode on `honeypot/`.

## Changing the database schema

1. Edit `honeypot/models.py`.
2. Generate a migration:
   ```bash
   uv run python -c "from alembic import command; from honeypot.db import alembic_config; \
     command.revision(alembic_config(), message='describe the change', autogenerate=True)"
   ```
3. Read the generated file in `honeypot/migrations/versions/` and fix anything autogenerate
   got wrong.
4. Run `make check`. `test_models_match_migrations` fails if models and migrations disagree.

Enums are stored as plain strings, so a new surface or hiding technique needs **no migration**.

## Diagrams

The images in `docs/images/` are generated from code. Edit `docs/images/make_diagrams.py`,
then run `python docs/images/make_diagrams.py`.

## Pull requests

- One focused change per PR, with a clear description of what and why.
- Update `CHANGELOG.md` under **Unreleased**.
- CI must pass: lint, types, tests on Python 3.12 and 3.13, SQLite and Postgres, and the
  Docker image build.
