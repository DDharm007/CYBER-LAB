import asyncio
import contextlib
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.engines.network_scanner import COMMON_SERVICES, classify_port_severity


@dataclass
class PortScanJob:
    id: str
    target: str
    ports: list[int]
    timeout_ms: int
    concurrency: int
    rate_delay_ms: int
    grab_banner: bool
    status: str = "running"
    total_ports: int = 0
    completed_ports: int = 0
    open_count: int = 0
    closed_count: int = 0
    filtered_count: int = 0
    results: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: float = 0.0
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self, include_results: bool = True) -> dict[str, Any]:
        progress = (
            round((self.completed_ports / self.total_ports) * 100, 1)
            if self.total_ports
            else 100.0
        )
        payload: dict[str, Any] = {
            "id": self.id,
            "target": self.target,
            "status": self.status,
            "total_ports": self.total_ports,
            "completed_ports": self.completed_ports,
            "progress_pct": progress,
            "open_count": self.open_count,
            "closed_count": self.closed_count,
            "filtered_count": self.filtered_count,
            "concurrency": self.concurrency,
            "timeout_ms": self.timeout_ms,
            "rate_delay_ms": self.rate_delay_ms,
            "grab_banner": self.grab_banner,
            "duration_ms": self.duration_ms,
            "created_at": self.created_at.isoformat(),
        }
        if include_results:
            payload["results"] = sorted(self.results, key=lambda r: r["port"])
        return payload


class PortScanJobManager:
    def __init__(self) -> None:
        self._jobs: dict[str, PortScanJob] = {}

    def create_job(
        self,
        *,
        target: str,
        ports: list[int],
        timeout_ms: int = 500,
        concurrency: int = 50,
        rate_delay_ms: int = 0,
        grab_banner: bool = True,
        job_id: str | None = None,
    ) -> PortScanJob:
        jid = job_id or str(uuid.uuid4())
        job = PortScanJob(
            id=jid,
            target=target,
            ports=ports,
            timeout_ms=max(100, min(timeout_ms, 3000)),
            concurrency=max(1, min(concurrency, 100)),
            rate_delay_ms=max(0, min(rate_delay_ms, 500)),
            grab_banner=grab_banner,
            total_ports=len(ports),
        )
        self._jobs[jid] = job
        return job

    def get_job(self, job_id: str) -> PortScanJob | None:
        return self._jobs.get(job_id)

    def cancel_job(self, job_id: str) -> PortScanJob | None:
        job = self._jobs.get(job_id)
        if not job:
            return None
        job.cancel_event.set()
        if job.status == "running":
            job.status = "cancelled"
        return job

    async def execute_job(self, job: PortScanJob) -> PortScanJob:
        start = time.perf_counter()
        sem = asyncio.Semaphore(job.concurrency)
        timeout_s = job.timeout_ms / 1000.0
        delay_s = job.rate_delay_ms / 1000.0

        async def probe(port: int) -> None:
            if job.cancel_event.is_set():
                return
            async with sem:
                if job.cancel_event.is_set():
                    return
                if delay_s > 0:
                    await asyncio.sleep(delay_s)
                t0 = time.perf_counter()
                banner: str | None = None
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(job.target, port),
                        timeout=timeout_s,
                    )
                    latency = round((time.perf_counter() - t0) * 1000, 2)
                    if job.grab_banner:
                        try:
                            raw = await asyncio.wait_for(reader.read(160), timeout=0.3)
                            if raw:
                                banner = raw.decode("utf-8", errors="ignore").strip()[:160]
                        except Exception:
                            banner = None
                    writer.close()
                    with contextlib.suppress(Exception):
                        await writer.wait_closed()
                    state = "open"
                    job.open_count += 1
                except ConnectionRefusedError:
                    latency = round((time.perf_counter() - t0) * 1000, 2)
                    state = "closed"
                    job.closed_count += 1
                except Exception:
                    latency = None
                    state = "filtered"
                    job.filtered_count += 1

                job.completed_ports += 1
                job.results.append(
                    {
                        "host": job.target,
                        "port": port,
                        "protocol": "tcp",
                        "state": state,
                        "service": COMMON_SERVICES.get(port),
                        "banner": banner,
                        "latency_ms": latency,
                        "severity": classify_port_severity(port, state),
                    }
                )

        await asyncio.gather(*(probe(p) for p in job.ports))
        job.duration_ms = round((time.perf_counter() - start) * 1000, 2)
        job.status = "cancelled" if job.cancel_event.is_set() else "completed"
        return job


job_manager = PortScanJobManager()
