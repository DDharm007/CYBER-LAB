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
    """Attempts to delegate TCP scanning to the persistent Rust network-engine.

    Returns None when the Rust worker is unreachable so Python can fall back cleanly.
    """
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
