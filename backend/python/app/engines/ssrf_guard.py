import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
}

CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}


@dataclass
class SsrfCheckResult:
    safe: bool
    reason: str
    resolved_ips: list[str]


def is_ip_unsafe(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj in CLOUD_METADATA_IPS
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def check_url_ssrf_safety(url: str, *, resolve_dns: bool = True) -> SsrfCheckResult:
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return SsrfCheckResult(
            safe=False,
            reason=f"Blocked URL scheme '{scheme or 'missing'}'; only http/https are permitted.",
            resolved_ips=[],
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return SsrfCheckResult(safe=False, reason="URL is missing a hostname.", resolved_ips=[])

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local"):
        return SsrfCheckResult(
            safe=False,
            reason=f"Blocked internal/metadata hostname '{hostname}'.",
            resolved_ips=[],
        )

    # Check literal IP first
    try:
        literal_ip = ipaddress.ip_address(hostname)
        if is_ip_unsafe(literal_ip):
            return SsrfCheckResult(
                safe=False,
                reason=f"Blocked non-public or metadata IP address '{literal_ip}'.",
                resolved_ips=[str(literal_ip)],
            )
        return SsrfCheckResult(
            safe=True,
            reason="Public IP address passed SSRF checks.",
            resolved_ips=[str(literal_ip)],
        )
    except ValueError:
        pass

    if not resolve_dns:
        return SsrfCheckResult(
            safe=True,
            reason="Static checks passed (DNS skipped).",
            resolved_ips=[],
        )

    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return SsrfCheckResult(
            safe=False,
            reason=f"Hostname '{hostname}' could not be resolved safely.",
            resolved_ips=[],
        )

    resolved: list[str] = []
    for info in infos:
        raw_ip = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if is_ip_unsafe(ip_obj):
            return SsrfCheckResult(
                safe=False,
                reason=f"Hostname resolves to blocked non-public IP '{ip_obj}'.",
                resolved_ips=[str(ip_obj)],
            )
        if str(ip_obj) not in resolved:
            resolved.append(str(ip_obj))

    if not resolved:
        return SsrfCheckResult(
            safe=False,
            reason="No safe public IP addresses resolved for hostname.",
            resolved_ips=[],
        )

    return SsrfCheckResult(safe=True, reason="All resolved IPs are public.", resolved_ips=resolved)
