# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-17

### Added

- Beacon server (FastAPI) logging canary requests as pixel, JSON or text.
- Canary generator: 8 hiding techniques × 3 arms (inline, page-level, control).
- Matched control canaries and reporting of lift over control.
- Report with Wilson 95% intervals and time to first hit, as table, CSV or JSON.
- Privacy: keyed HMAC of client IPs, header scrubbing and size caps, `prune` for retention.
- Trusted-proxy client IP resolution, with a warning when a proxy is not configured.
- Per-source rate limiting of stored hits.
- Optional request-time ASN attribution from a local `.mmdb` database.
- Alembic migrations, with an advisory lock on Postgres and a schema check at startup.
- Production safety checks, a database-aware `/healthz`, and security headers.
- Docker image: multi-stage, non-root, built from the lockfile.
- CI on Python 3.12 and 3.13, SQLite and Postgres 16, with 100% branch coverage.

[Unreleased]: https://github.com/saurav003e/ai-agent-injection-honeypot/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/saurav003e/ai-agent-injection-honeypot/releases/tag/v0.1.0
