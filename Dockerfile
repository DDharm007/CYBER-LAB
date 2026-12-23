# Multi-stage production Dockerfile for CYBER//LAB Python FastAPI Backend
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY backend/python/requirements.txt ./requirements.txt
RUN pip install --prefix=/install -r requirements.txt


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --system cyberlab && useradd --system --gid cyberlab --create-home cyberlab

WORKDIR /app

COPY --from=builder /install /usr/local
COPY backend/python/app ./app
COPY backend/python/main.py ./main.py
COPY backend/python/alembic.ini ./alembic.ini
COPY migrations ./migrations

RUN chown -R cyberlab:cyberlab /app
USER cyberlab

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/ready')" || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
