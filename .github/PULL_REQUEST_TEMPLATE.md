## What and why

<!-- What does this change, and why is it needed? -->

## Checklist

- [ ] `make check` passes (lint, strict types, tests, 100% coverage)
- [ ] Tests added or updated for every behaviour change
- [ ] Schema changed? A migration is included and `test_models_match_migrations` passes
- [ ] Payloads still request one benign GET and nothing more ([ETHICS.md](../ETHICS.md))
- [ ] No raw IPs or other identifying data can reach storage
- [ ] `CHANGELOG.md` updated under **Unreleased**
