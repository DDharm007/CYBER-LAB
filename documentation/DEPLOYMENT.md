# CYBER//LAB — Deployment Guide (Container-Native)

CYBER//LAB deploys from a single monorepo using standard OCI containers and PostgreSQL 16.
No serverless function runtime is used because network scanning, file integrity monitoring, and SIEM correlation require persistent, long-lived worker processes.

## Services

| Service | Image Build | Port | Purpose |
| --- | --- | --- | --- |
| `frontend` | `infrastructure/Dockerfile.frontend` | `80` (mapped to `8080` locally) | Nginx serving the Vite production build and reverse-proxying `/api/` |
| `python-api` | `Dockerfile` | `8000` | Persistent FastAPI + Uvicorn REST API |
| `rust-engine` | `infrastructure/Dockerfile.rust` | `8090` (internal only) | Tokio + Axum worker for high-concurrency network & hashing tasks |
| `postgres` | `postgres:16-alpine` | `5432` (internal only in prod) | Primary relational database with persistent volume |

## Local Deployment with Docker Compose

1. Copy `.env.example` to `.env` and replace all placeholder secrets:
   ```bash
   cp .env.example .env
   ```
2. Build and start all services:
   ```bash
   docker compose up --build -d
   ```
3. Verify health endpoints:
   - Frontend: `http://localhost:8080/healthz`
   - Python API readiness: `http://localhost:8000/api/v1/ready`
   - Combined health (includes Rust probe): `http://localhost:8000/api/v1/health`

## Hardened Production Deployment (`docker-compose.prod.yml`)

`docker-compose.prod.yml` enforces strict production controls:
- **`APP_ENV=production`**: FastAPI refuses to start with a missing or weak `JWT_SECRET_KEY` (< 32 chars).
- **No default secrets**: `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `JWT_SECRET_KEY`, `RUST_INTERNAL_TOKEN`, and `CORS_ORIGINS` use `${VAR:?required}` interpolation.
- **Network isolation**: `postgres` and `rust-engine` attach only to the `internal: true` bridge network; only `frontend` publishes an HTTP port.
- **Container hardening**: `no-new-privileges:true`, read-only root filesystem on `rust-engine`, explicit CPU/memory limits, and healthchecks on every service.

### Provisioning Steps

1. Generate strong secrets (do not commit them):
   ```bash
   export POSTGRES_USER=cyberlab
   export POSTGRES_PASSWORD="$(openssl rand -base64 32)"
   export POSTGRES_DB=cyberlab
   export JWT_SECRET_KEY="$(openssl rand -base64 48)"
   export RUST_INTERNAL_TOKEN="$(openssl rand -base64 32)"
   export CORS_ORIGINS="https://cyberlab.example.com"
   ```
2. Run database migrations before rolling out new API containers:
   ```bash
   docker compose -f docker-compose.prod.yml run --rm python-api alembic upgrade head
   ```
3. Start the production stack behind a TLS-terminating reverse proxy (Caddy, Traefik, Nginx, or cloud load balancer):
   ```bash
   docker compose -f docker-compose.prod.yml up --build -d
   ```
4. Back up and restore PostgreSQL regularly:
   ```bash
   # Backup
   docker exec cyberlab-prod-postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > cyberlab_backup.sql
   # Restore
   docker exec -i cyberlab-prod-postgres psql -U "$POSTGRES_USER" "$POSTGRES_DB" < cyberlab_backup.sql
   ```

## Security & Scope Configuration

- Configure `CORS_ORIGINS` strictly to your deployed frontend origin(s).
- Configure `ALLOWED_SCAN_CIDRS` strictly to your explicitly authorised assessment ranges.
- Configure `FIM_ALLOWED_ROOTS` in production to restrict monitored directories to approved paths.
- Keep `rust-engine` unreachable from public networks and rotate `RUST_INTERNAL_TOKEN` periodically.
