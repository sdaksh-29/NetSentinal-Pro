# NetSentinel Pro — single-container image (API + built dashboard on one port)
#
#   docker compose up --build        →  http://127.0.0.1:8000
#
# The container runs the Simulation Lab out of the box. Live capture inside
# Docker is only possible on Linux hosts with host networking and NET_RAW
# (see docker-compose.yml); on Windows use the native installation instead.

# ── Stage 1: build the React dashboard ──────────────────────────────────────
FROM node:22-alpine AS frontend
# Optional: use a private npm mirror (docker build --build-arg NPM_CONFIG_REGISTRY=...)
ARG NPM_CONFIG_REGISTRY
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ── Stage 2: Python runtime ─────────────────────────────────────────────────
FROM python:3.12-slim
# Optional: use a private PyPI mirror (docker build --build-arg PIP_INDEX_URL=... --build-arg PIP_TRUSTED_HOST=...)
ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETSENTINEL_HOST=0.0.0.0 \
    NETSENTINEL_PORT=8000 \
    NETSENTINEL_DATA_DIR=/data \
    NETSENTINEL_LOG_DIR=/data/logs \
    NETSENTINEL_FRONTEND_DIST=/app/frontend/dist
WORKDIR /app/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=frontend /build/dist /app/frontend/dist
RUN useradd --create-home --uid 10001 netsentinel && mkdir -p /data && chown netsentinel /data
USER netsentinel
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"
CMD ["python", "run.py"]
