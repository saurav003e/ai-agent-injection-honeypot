# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first (cached layer), from the lockfile: reproducible builds.
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project --extra postgres
COPY honeypot ./honeypot
# Non-editable: the package (including migrations) lives inside the venv; no source needed at runtime.
RUN uv sync --frozen --no-dev --no-editable --extra postgres

FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH" \
    HP_ENV=production HP_DATABASE_URL=sqlite:////data/honeypot.db
RUN useradd --system --uid 10001 hp && mkdir /data && chown hp /data
COPY --from=build --chown=hp /app/.venv /app/.venv
WORKDIR /app
USER hp
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
# Migrates, then serves. Refuses to start unless HP_IP_HASH_SALT, an https HP_BEACON_BASE_URL
# and a real HP_RESEARCH_CONTACT are set. Behind a reverse proxy, also set HP_TRUSTED_PROXIES.
CMD ["honeypot", "serve", "--host", "0.0.0.0", "--port", "8000"]
