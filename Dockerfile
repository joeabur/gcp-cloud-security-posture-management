FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_CACHE_DIR=/tmp/uv-cache

WORKDIR /app

RUN useradd --create-home --uid 10001 app \
    && python -m pip install --no-cache-dir uv==0.13.16 \
    && chown app:app /app

COPY --chown=app:app . .
USER app

RUN uv sync --locked

CMD ["uv", "run", "--locked", "pytest", "-q"]
