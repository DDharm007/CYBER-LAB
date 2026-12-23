import asyncio
import contextlib
import time
from typing import Any

from app.core.config import Settings
from app.integrations.rust_client import rust_tcp_scan

COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
}

SENSITIVE_OPEN_PORTS = {21, 23, 445, 3389, 6379}


def classify_port_severity(port: int, state: str) -> str:
    if state != "open":
        return "info"
    if port in SENSITIVE_OPEN_PORTS:
        return "medium"
    return "info"


async def _scan_single_port(
    host: str,
    port: int,
    timeout_s: float,
    grab_banner: bool = False,
) -> dict[str, Any]:
    start = time.perf_counter()
    banner: str | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout_s,
        )
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        if grab_banner:
            try:
                raw = await asyncio.wait_for(reader.read(128), timeout=0.25)
                if raw:
                    banner = raw.decode("utf-8", errors="ignore").strip()[:120]
            except Exception:
                banner = None
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        state = "open"
    except ConnectionRefusedError:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        state = "closed"
    except Exception:
        latency_ms = None
        state = "filtered"

    return {
        "host": host,
        "port": port,
        "protocol": "tcp",
        "state": state,
        "service": COMMON_SERVICES.get(port),
        "banner": banner,
        "latency_ms": latency_ms,
        "severity": classify_port_severity(port, state),
    }


async def execute_network_scan(
    *,
    settings: Settings,
    hosts: list[str],
    ports: list[int],
    timeout_ms: int,
    concurrency: int,
    authorization_confirmed: bool,
    prefer_rust: bool = True,
    grab_banner: bool = False,
) -> tuple[str, list[dict[str, Any]], float]:
    start = time.perf_counter()
    if prefer_rust:
        rust_response = await rust_tcp_scan(
            settings,
            hosts=hosts,
            ports=ports,
            timeout_ms=timeout_ms,
            concurrency=concurrency,
            authorization_confirmed=authorization_confirmed,
        )
        if rust_response is not None and isinstance(rust_response.get("results"), list):
            normalized = [
                {
                    "host": item["host"],
                    "port": int(item["port"]),
                    "protocol": "tcp",
                    "state": item["state"],
                    "service": item.get("service") or COMMON_SERVICES.get(int(item["port"])),
                    "banner": None,
                    "latency_ms": item.get("latency_ms"),
                    "severity": classify_port_severity(int(item["port"]), item["state"]),
                }
                for item in rust_response["results"]
            ]
            return "rust-network-engine", normalized, round((time.perf_counter() - start) * 1000, 2)

    sem = asyncio.Semaphore(max(1, min(concurrency, 64)))
    timeout_s = max(0.1, min(timeout_ms / 1000.0, 3.0))

    async def bounded_scan(h: str, p: int) -> dict[str, Any]:
        async with sem:
            return await _scan_single_port(h, p, timeout_s, grab_banner=grab_banner)

    tasks = [bounded_scan(h, p) for h in hosts for p in ports]
    results = list(await asyncio.gather(*tasks))
    results.sort(key=lambda r: (r["host"], r["port"]))
    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    return "python-asyncio-fallback", results, duration_ms
