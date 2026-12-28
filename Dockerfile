# Convenience root Dockerfile (kept in sync with deploy/Dockerfile).
# Build from repository root: docker build -t im-gateway:1.0.0 .
FROM python:3.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential git \
    && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip wheel --no-deps --wheel-dir /wheels . \
    && python -m pip wheel --wheel-dir /wheels "psycopg[binary]>=3.2,<4"

FROM python:3.11-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="im-gateway" \
      org.opencontainers.image.description="Multi-channel IM agent gateway with pluggable headless AI backends" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IMGW_HOST=0.0.0.0 \
    IMGW_PORT=8000 \
    IMGW_SQLITE_PATH=/app/data/im_gateway.db \
    IMGW_AGENT_WORKING_DIR=/app/data/workspace
RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg git curl ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 imgw \
    && useradd -u 10001 -g imgw -m -d /app imgw
COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
RUN mkdir -p /app/data/workspace /app/config && chown -R imgw:imgw /app
USER imgw
WORKDIR /app
VOLUME ["/app/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["im-gateway", "serve"]
