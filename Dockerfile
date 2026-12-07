# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.19 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# git + ssh are needed only here, to fetch the private oaf-kernel dependency.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p -m 0700 /root/.ssh \
    && printf 'Host github.com\n  StrictHostKeyChecking yes\n' >> /root/.ssh/config
# github.com's pinned host keys (OpenAgenticFramework#712), never a key learnt from the network.
COPY .github/github_known_hosts /root/.ssh/known_hosts
WORKDIR /app
COPY pyproject.toml uv.lock ./
# The deploy key is forwarded by BuildKit (docker build --ssh default) and never stored in a layer.
RUN --mount=type=cache,target=/root/.cache/uv --mount=type=ssh \
    uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv --mount=type=ssh \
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
