import ipaddress
from dataclasses import dataclass

MAX_ALLOWED_HOSTS = 256

BLOCKED_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class TargetPolicyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ValidatedTarget:
    target: str
    target_type: str
    expanded_hosts: list[str]
    expanded_host_count: int
    reason: str


def validate_scan_target(
    raw_target: str,
    *,
    authorization_confirmed: bool,
    allowed_cidrs: list[str],
    max_hosts: int = MAX_ALLOWED_HOSTS,
) -> ValidatedTarget:
    if not authorization_confirmed:
        raise TargetPolicyError(
            "AUTHORIZATION_REQUIRED",
            "Explicit user authorisation confirmation is required before scanning any target.",
        )

    target = raw_target.strip()
    if not target:
        raise TargetPolicyError("EMPTY_TARGET", "Target IP or CIDR must not be empty.")

    try:
        ip_obj = ipaddress.ip_address(target)
        network = ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}", strict=False)
        target_type = "ip"
    except ValueError:
        try:
            network = ipaddress.ip_network(target, strict=False)
            target_type = "cidr"
        except ValueError as exc:
            raise TargetPolicyError(
                "INVALID_TARGET",
                f"Invalid IP address or CIDR notation: {target}",
            ) from exc

    for blocked in BLOCKED_METADATA_IPS:
        if blocked.version == network.version and blocked in network:
            raise TargetPolicyError(
                "BLOCKED_METADATA_ENDPOINT",
                "Target touches a blocked cloud instance metadata endpoint.",
            )

    if network.num_addresses > max_hosts:
        raise TargetPolicyError(
            "RANGE_TOO_LARGE",
            f"CIDR range has {network.num_addresses} addresses; max allowed is {max_hosts}.",
        )

    parsed_allowlist = []
    for raw_cidr in allowed_cidrs:
        cleaned = raw_cidr.strip()
        if cleaned:
            parsed_allowlist.append(ipaddress.ip_network(cleaned, strict=False))

    if not any(
        allowed.version == network.version and network.subnet_of(allowed)
        for allowed in parsed_allowlist
    ):
        raise TargetPolicyError(
            "OUTSIDE_ALLOWLIST",
            "Target is outside the configured authorised CIDR allowlist.",
        )

    expanded = [str(host) for host in network]
    return ValidatedTarget(
        target=target,
        target_type=target_type,
        expanded_hosts=expanded,
        expanded_host_count=len(expanded),
        reason="Target validated against authorised CIDR policy.",
    )


def parse_ports(port_spec: str, *, max_ports: int = 1024) -> list[int]:
    spec = port_spec.strip()
    if not spec:
        raise TargetPolicyError("INVALID_PORTS", "Port specification must not be empty.")

    ports: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            bounds = token.split("-", 1)
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise TargetPolicyError("INVALID_PORTS", f"Invalid port range: {token}")
            start, end = int(bounds[0]), int(bounds[1])
            if start < 1 or end > 65535 or start > end:
                raise TargetPolicyError("INVALID_PORTS", f"Port range out of bounds: {token}")
            if len(ports) + (end - start + 1) > max_ports:
                raise TargetPolicyError(
                    "TOO_MANY_PORTS",
                    f"Port count exceeds maximum allowed ({max_ports}).",
                )
            ports.update(range(start, end + 1))
        else:
            if not token.isdigit():
                raise TargetPolicyError("INVALID_PORTS", f"Invalid port number: {token}")
            num = int(token)
            if num < 1 or num > 65535:
                raise TargetPolicyError("INVALID_PORTS", f"Port number out of bounds: {num}")
            ports.add(num)
            if len(ports) > max_ports:
                raise TargetPolicyError(
                    "TOO_MANY_PORTS",
                    f"Port count exceeds maximum allowed ({max_ports}).",
                )

    if not ports:
        raise TargetPolicyError("INVALID_PORTS", "No valid ports specified.")
    return sorted(ports)
