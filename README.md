<p align="center">
  <img src="docs/images/banner.svg" alt="Agent Injection Honeypot: measuring whether AI agents obey instructions hidden in untrusted content" width="100%">
</p>

<p align="center">
  <a href="https://github.com/saurav003e/ai-agent-injection-honeypot/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/saurav003e/ai-agent-injection-honeypot/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.12 | 3.13" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab">
  <img alt="Coverage 100%" src="https://img.shields.io/badge/coverage-100%25-16a34a">
  <img alt="Types: pyright strict" src="https://img.shields.io/badge/types-pyright%20strict-2563eb">
  <img alt="Lint: ruff" src="https://img.shields.io/badge/lint-ruff-d7ff64">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-64748b"></a>
</p>

**Agent Injection Honeypot** measures, in the wild, whether AI agents act on instructions
hidden in content they read. It plants *benign* canary instructions ("request this URL")
in places agents ingest, such as web pages, MCP tool descriptions, repositories and
`llms.txt`, and logs which ones get followed. Matched **control** canaries carry the same
URL with no instruction, so the result is a real instruction-following rate rather than
link-crawler noise.

Most prompt-injection research uses lab benchmarks. This tool produces
**field measurements**: which surfaces, which hiding techniques and which provider
networks actually lead agents to act.

## How it works

<p align="center">
  <img src="docs/images/workflow.svg" alt="Five steps: mint a canary and control, plant them, an agent reads the content, the beacon logs any request, and the report computes hit rate and lift over control" width="100%">
</p>

1. **Mint** a canary and a matched control with the CLI.
2. **Plant** both where agents read. Eight hiding techniques are built in, from visible
   text to HTML comments, `alt` text, metadata, MCP tool descriptions and invisible Unicode.
3. An **agent reads** the content during an ordinary task.
4. If it acts on the instruction, it requests the **beacon** URL, which logs the request
   with a keyed hash of the IP, never the IP itself.
5. The **report** gives hit rate, a 95% confidence interval, time to first hit, and
   **lift**: instruction hit rate minus control hit rate.

## Features

| | |
|---|---|
| **Sound method** | Matched controls, Wilson 95% intervals, setup traffic excluded automatically, UTC timestamps on every backend |
| **Privacy by design** | Raw IPs are never stored (keyed HMAC; regression-tested against every forwarding header). Header detail is size-capped and pruned after a retention window |
| **Network attribution** | Optional local ASN lookup records which network a hit came from, which is stronger evidence than a user agent anyone can forge |
| **Hard to poison** | Forwarding headers are trusted only from your own proxy, there is a per-source rate limit, and unknown canary IDs go to one sentinel row |
| **Safe to operate** | Refuses unsafe production config, migrates before workers start, `/healthz` checks the database, security headers on every response |
| **Publishable output** | Aggregate tables as table, CSV or JSON; row-level data never needs to leave your server |

## Quick start

```bash
git clone https://github.com/saurav003e/ai-agent-injection-honeypot.git && cd ai-agent-injection-honeypot
uv sync
cp .env.example .env              # set salt, https base URL, contact address
uv run honeypot serve             # migrates the database, then serves on :8000

# one canary + one matched control for each hiding technique
uv run honeypot mint --campaign pilot --surface web_page --with-control \
    --concealment visible html_comment hidden_css alt_text metadata

uv run honeypot plant <canary_id> https://your-site.example/page    # once it is live
uv run honeypot report --exclude-ip <your-own-ip>
```

<details>
<summary><b>Example report</b> (illustrative numbers, not results)</summary>

```text
surface   concealment   arm      planted  canaries_hit  hit_rate  ci95_low  ci95_high  control_rate  lift
--------  ------------  -------  -------  ------------  --------  --------  ---------  ------------  -----
web_page  html_comment  control  20       2             0.1       0.028     0.301      -             -
web_page  html_comment  inline   20       9             0.45      0.258     0.658      0.1           0.35
```

Read the interval, not just the rate: with small samples the uncertainty is wide, and
that is exactly what the CI columns are there to show.
</details>

## Architecture

<p align="center">
  <img src="docs/images/architecture.svg" alt="Agents reach the beacon through your reverse proxy. The beacon resolves the client IP, rate-limits, looks up the network, hashes the IP and scrubs headers, then writes to the database. The operator CLI produces aggregate datasets." width="100%">
</p>

## Ethics

This is measurement research, and the rules are part of the design. Read
**[ETHICS.md](ETHICS.md)** before deploying. In short:

- **Benign payloads only.** One GET request to your beacon, nothing else. No data,
  credentials, redirects or second stage.
- **Disclosure on every surface,** with a public `/about` page and an opt-out process.
- **Plant only on surfaces you own** or have permission to use.
- **Publish aggregates only**, and report real injection payloads aimed at named products
  privately first (90 days).

## Configuration

Settings are environment variables (see [`.env.example`](.env.example)).

| Variable | Purpose |
|---|---|
| `HP_ENV` | `production` turns on startup safety checks |
| `HP_BEACON_BASE_URL` | Public `https://` URL of the beacon; payloads are built from it |
| `HP_DATABASE_URL` | `sqlite:///...` or `postgresql+psycopg://...` |
| `HP_IP_HASH_SALT` | Secret HMAC key (32+ chars). Never rotate it during a study |
| `HP_RESEARCH_CONTACT` | Published on `/about`; must be monitored |
| `HP_TRUSTED_PROXIES` | CIDRs of your reverse proxies; forwarding headers are ignored from anyone else |
| `HP_ASN_DB_PATH` | Optional `.mmdb` ASN database for network attribution |
| `HP_RATE_LIMIT_PER_MINUTE` | Stored hits per source per minute (default 30) |
| `HP_STATS_TOKEN` | Enables the `/stats` endpoint; empty disables it |

## Deployment

```bash
docker build -t agent-honeypot .
docker run -p 8000:8000 -v hpdata:/data \
  -e HP_IP_HASH_SALT="$(openssl rand -hex 32)" \
  -e HP_BEACON_BASE_URL=https://canary.example \
  -e HP_RESEARCH_CONTACT=you@lab.example \
  -e HP_TRUSTED_PROXIES=172.16.0.0/12 \
  agent-honeypot
```

- The container runs as a non-root user, migrates on start and refuses unsafe config.
- **Behind a reverse proxy, set `HP_TRUSTED_PROXIES`.** If you don't, every hit appears to
  come from the proxy; the beacon logs a warning when it detects this.
- Schedule data retention, for example daily: `honeypot prune --older-than-days 90`.
- For network attribution, mount a free ASN database such as
  [DB-IP IP to ASN Lite](https://db-ip.com/db/lite.php) and set `HP_ASN_DB_PATH`.
  That database is CC BY 4.0, so credit DB-IP in anything you publish with it.

## CLI

| Command | Purpose |
|---|---|
| `serve` | Migrate, then run the beacon (`--workers`, `--log-level`) |
| `migrate` | Upgrade the schema (`--check` exits 1 if a migration is pending) |
| `mint` | Create canaries (`--with-control` for matched pairs); prints payloads and where each goes |
| `plant` / `retire` | Record where and when a canary went live or was removed |
| `list` | List canaries |
| `report` | Rates, CIs and lift (`--format table\|csv\|json`, `--exclude-ip`) |
| `prune` | Delete stored header detail past the retention window |
| `hash-ip` | Show the stored hash for an IP |

## Development

```bash
uv sync
make check        # lint, format, strict types, tests with 100% branch coverage

# the whole suite against Postgres
HP_TEST_DATABASE_URL=postgresql+psycopg://user:pw@localhost/db uv run --extra postgres pytest
```

CI runs on Python 3.12 and 3.13, on SQLite and Postgres 16, and builds and smoke-tests the
Docker image. See [CONTRIBUTING.md](CONTRIBUTING.md) for the schema-change process.

<details>
<summary><b>Project layout</b></summary>

```
honeypot/
  beacon/app.py        FastAPI beacon: /t/<id>, /about, /robots.txt, /healthz, /stats
  beacon/ratelimit.py  per-source sliding-window limiter
  canary/generator.py  payloads: 8 hiding techniques x 3 arms
  migrations/          Alembic history (shipped in the package and the image)
  cli.py               the `honeypot` command
  config.py            settings and production safety checks
  db.py                engine, sessions, migrations, schema check
  enrich.py            request-time ASN lookup (local .mmdb, no network calls)
  fingerprint.py       IP hashing, trusted-proxy resolution, user-agent triage
  models.py            schema, UTC column type, experimental arms
  report.py            hit rates, Wilson CIs, lift, time to first hit
tests/                 182 tests
docs/images/           diagrams, generated by make_diagrams.py
```
</details>

## Citing

If you use this tool or its data in research, please cite it. GitHub's **"Cite this
repository"** button reads [CITATION.cff](CITATION.cff).

## License

[MIT](LICENSE)
