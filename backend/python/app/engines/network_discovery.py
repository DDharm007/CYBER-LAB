import asyncio
import contextlib
import time
from dataclasses import dataclass

DEFAULT_DISCOVERY_PORTS = (22, 80, 443, 8080, 3389)


@dataclass
class DiscoveredHost:
    host: str
    alive: bool
    latency_ms: float | None
    responded_port: int | None


async def _probe_host_port(host: str, port: int, timeout_s: float) -> tuple[bool, float | None]:
    start = time.perf_counter()
    try:
        conn = asyncio.open_connection(host, port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout_s)
        latency = round((time.perf_counter() - start) * 1000, 2)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return True, latency
    except ConnectionRefusedError:
        # Host actively replied with RST -> alive
        latency = round((time.perf_counter() - start) * 1000, 2)
        return True, latency
    except Exception:
        return False, None


async def discover_hosts(
    hosts: list[str],
    *,
    probe_ports: tuple[int, ...] = DEFAULT_DISCOVERY_PORTS,
    timeout_ms: int = 400,
    max_concurrency: int = 32,
) -> list[DiscoveredHost]:
    semaphore = asyncio.Semaphore(max(1, min(max_concurrency, 64)))
    timeout_s = max(0.1, min(timeout_ms / 1000.0, 2.0))

    async def probe_one(host: str) -> DiscoveredHost:
        async with semaphore:
            for port in probe_ports:
                alive, latency = await _probe_host_port(host, port, timeout_s)
                if alive:
                    return DiscoveredHost(
                        host=host,
                        alive=True,
                        latency_ms=latency,
                        responded_port=port,
                    )
            return DiscoveredHost(host=host, alive=False, latency_ms=None, responded_port=None)

    return await asyncio.gather(*(probe_one(h) for h in hosts))
