FROM python:3.13-slim-bookworm

WORKDIR /app

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ENV PATH=/app/.venv/bin:$PATH

COPY pyproject.toml uv.lock ./
COPY src ./src
RUN pip install --no-cache-dir 'uv>=0.8,<1' && uv sync --locked --no-dev

USER 10001:10001

CMD ["python", "-m", "kuberisk.runtime.controller"]
