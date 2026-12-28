# syntax=docker/dockerfile:1
# One image for the website, the bot, the collector and migrations.
# Compose decides which one a container runs.

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# Packages first: they change less often than our code, so most builds reuse this layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY alembic.ini ./
COPY migrations ./migrations
COPY data ./data
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PHISHSCOPE_LOG_JSON=true
USER app
# --proxy-headers: take visitors' addresses from Caddy, or everyone shares one rate limit.
CMD ["uvicorn", "phishscope.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
    "--no-access-log", "--proxy-headers", "--forwarded-allow-ips", "*"]
