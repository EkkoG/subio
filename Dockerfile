FROM python:3.12-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_VERSION=0.13.6 \
    UV_NO_CACHE=1

WORKDIR /app

RUN python -m pip install --no-cache-dir "uv==${UV_VERSION}"

# Install locked third-party dependencies first so source edits keep the layer cached.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra server --no-install-project

COPY src ./src
RUN uv sync --frozen --no-dev --extra server --no-editable

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}"

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv

RUN useradd --create-home --shell /usr/sbin/nologin subio

USER subio

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import http.client; conn = http.client.HTTPConnection('127.0.0.1', 8000, timeout=3); conn.request('GET', '/'); raise SystemExit(0 if conn.getresponse().status != 503 else 1)"

ENTRYPOINT ["subio"]
CMD ["serve", "/config/config.toml", "--host", "0.0.0.0", "--port", "8000"]
