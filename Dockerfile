# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.19 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# git is needed only here, to fetch the oaf-kernel dependency over https.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim AS runtime
ARG BUILD_COMMIT=dev
ENV OAF_BUILD_COMMIT=${BUILD_COMMIT} \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home oaf
WORKDIR /app
COPY --from=build --chown=oaf:oaf /app/.venv /app/.venv
RUN ["python", "-c", "import oaf_triggers.app, oaf_triggers.migrations"]
USER oaf
# 8004: the public trigger and webhook API the gateway routes here (P2-G5); 9000: the internal listener.
EXPOSE 8004 9000
CMD ["oaf-triggers"]
