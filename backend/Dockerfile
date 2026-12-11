# NetSentinel Pro — backend-only image (the root Dockerfile builds API + dashboard together)
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETSENTINEL_HOST=0.0.0.0 \
    NETSENTINEL_DATA_DIR=/data \
    NETSENTINEL_LOG_DIR=/data/logs \
    NETSENTINEL_SERVE_FRONTEND=false
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home --uid 10001 netsentinel && mkdir -p /data && chown netsentinel /data
USER netsentinel
EXPOSE 8000
CMD ["python", "run.py"]
