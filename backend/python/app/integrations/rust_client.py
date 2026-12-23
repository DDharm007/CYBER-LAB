from typing import Any

import httpx

from app.core.config import Settings


async def rust_tcp_scan(
    settings: Settings,
    *,
    hosts: list[str],
    ports: list[int],
    timeout_ms: int,
    concurrency: int,
    authorization_confirmed: bool,
) -> dict[str, Any] | None:
    """Attempts to delegate TCP scanning to the persistent Rust network-engine."""
    url = f"{settings.rust_engine_url.rstrip('/')}/internal/scan/tcp"
    headers = {"Content-Type": "application/json"}
    if settings.rust_internal_token:
        headers["X-Internal-Token"] = settings.rust_internal_token

    payload = {
        "hosts": hosts,
        "ports": ports,
        "timeout_ms": timeout_ms,
        "concurrency": concurrency,
        "authorization_confirmed": authorization_confirmed,
    }
    try:
        async with httpx.AsyncClient(timeout=max(5.0, (timeout_ms / 1000.0) * 8)) as client:
            res = await client.post(url, json=payload, headers=headers)
            if res.status_code == 200:
                return res.json()  # type: ignore[no-any-return]
    except Exception:
        return None
    return None


async def rust_hash_directory(
    settings: Settings,
    *,
    root_path: str,
    max_files: int = 2000,
) -> dict[str, Any] | None:
    """Attempts to delegate streaming SHA-256 directory hashing to the Rust engine."""
    url = f"{settings.rust_engine_url.rstrip('/')}/internal/integrity/hash"
    headers = {"Content-Type": "application/json"}
    if settings.rust_internal_token:
        headers["X-Internal-Token"] = settings.rust_internal_token

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.post(
                url,
                json={"root_path": root_path, "max_files": max_files},
                headers=headers,
            )
            if res.status_code == 200:
                return res.json()  # type: ignore[no-any-return]
    except Exception:
        return None
    return None
