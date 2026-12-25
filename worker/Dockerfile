# To pin to a specific base image digest, replace the FROM lines with a digest-pinned reference,
# for example: `FROM python:3.15-slim-bookworm@sha256:<digest>`.
# Locally you can fetch the digest with `docker pull python:3.15-slim-bookworm` then
# `docker inspect --format='{{index .RepoDigests 0}}' python:3.15-slim-bookworm`.
FROM python:3.15-slim-bookworm AS builder

WORKDIR /app

# Install build deps for psycopg2 (minimal)
# `build-essential` provides libc headers (stdlib.h) and make which are required
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN python -m pip install --upgrade pip setuptools wheel && \
    pip install --prefix=/install --no-cache-dir -r requirements.txt


# -----------------------------
# Final runtime image
# -----------------------------
FROM python:3.15-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Install only runtime libs (minimal)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy worker source
COPY src/ /app/

# Create non-root user with fixed UID and fix permissions (use 1001 to avoid colliding with host 1000)
RUN useradd -u 1001 -m -s /usr/sbin/nologin workeruser && chown -R workeruser:workeruser /app
USER workeruser

# The slim image has no `ps`, so read the main process from /proc instead
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["grep", "-qa", "worker.py", "/proc/1/cmdline"]

CMD ["python", "worker.py"]
