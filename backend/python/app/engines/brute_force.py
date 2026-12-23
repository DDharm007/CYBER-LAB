import json
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

FAIL_SSH_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure)"
    r"(?:.*?(?:for\s+(?:invalid user\s+)?(?P<user>[a-zA-Z0-9._-]+)))?"
    r".*?from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)
SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
GENERIC_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
GENERIC_FAIL_RE = re.compile(
    r"(failed password|authentication failure|login failed|invalid credentials|invalid user)",
    re.IGNORECASE,
)


def _parse_ts(line: str, fallback: datetime) -> datetime:
    if m := ISO_TS_RE.search(line):
        raw = m.group(1).replace(" ", "T")
        try:
            dt = datetime.fromisoformat(raw)
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    if m := SYSLOG_TS_RE.search(line):
        try:
            dt = datetime.strptime(f"{fallback.year} {m.group(1)}", "%Y %b %d %H:%M:%S")
            return dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return fallback


def parse_auth_failures(raw_text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    now = datetime.now(UTC)

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                status_val = str(obj.get("status") or obj.get("event") or "").lower()
                msg = str(obj.get("message") or obj.get("msg") or "")
                if any(k in f"{status_val} {msg}".lower() for k in ("fail", "invalid", "denied")):
                    ip = str(obj.get("source_ip") or obj.get("ip") or "")
                    user = str(obj.get("username") or obj.get("user") or "unknown")
                    ts_raw = str(obj.get("timestamp") or obj.get("time") or "")
                    if ip:
                        events.append(
                            {
                                "line_number": line_no,
                                "timestamp": _parse_ts(ts_raw, now),
                                "source_ip": ip,
                                "username": user,
                            }
                        )
                continue
            except Exception:
                pass

        if m := FAIL_SSH_RE.search(line):
            events.append(
                {
                    "line_number": line_no,
                    "timestamp": _parse_ts(line, now),
                    "source_ip": m.group("ip"),
                    "username": (m.group("user") or "unknown").lower(),
                }
            )
            continue

        if GENERIC_FAIL_RE.search(line):
            ip_match = GENERIC_IP_RE.search(line)
            if ip_match:
                events.append(
                    {
                        "line_number": line_no,
                        "timestamp": _parse_ts(line, now),
                        "source_ip": ip_match.group(1),
                        "username": "unknown",
                    }
                )

    events.sort(key=lambda e: e["timestamp"])
    return events


def detect_brute_force(
    raw_text: str,
    *,
    window_seconds: int = 300,
    ip_threshold: int = 5,
    spray_threshold: int = 4,
    account_threshold: int = 5,
    ignore_ips: list[str] | None = None,
) -> dict[str, Any]:
    ignored = {ip.strip() for ip in (ignore_ips or []) if ip.strip()}
    all_failures = parse_auth_failures(raw_text)
    failures = [ev for ev in all_failures if ev["source_ip"] not in ignored]
    suppressed = len(all_failures) - len(failures)

    ip_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    user_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ip_totals: Counter[str] = Counter()

    for ev in failures:
        ip_buckets[ev["source_ip"]].append(ev)
        user_buckets[ev["username"]].append(ev)
        ip_totals[ev["source_ip"]] += 1

    detections: list[dict[str, Any]] = []

    # 1. Single-IP credential brute force & password spraying
    for ip, evs in ip_buckets.items():
        left = 0
        max_window_count = 0
        max_distinct_users: set[str] = set()
        peak_start = evs[0]["timestamp"]
        peak_end = evs[0]["timestamp"]

        for right, ev in enumerate(evs):
            while (ev["timestamp"] - evs[left]["timestamp"]).total_seconds() > window_seconds:
                left += 1
            window_slice = evs[left : right + 1]
            if len(window_slice) > max_window_count:
                max_window_count = len(window_slice)
                peak_start = window_slice[0]["timestamp"]
                peak_end = window_slice[-1]["timestamp"]
            users_in_win = {x["username"] for x in window_slice if x["username"] != "unknown"}
            if len(users_in_win) > len(max_distinct_users):
                max_distinct_users = users_in_win

        if max_window_count >= ip_threshold:
            detections.append(
                {
                    "pattern": "credential_brute_force",
                    "severity": "critical" if max_window_count >= ip_threshold * 2 else "high",
                    "source_ip": ip,
                    "target_account": None,
                    "attempt_count": max_window_count,
                    "distinct_accounts": len(max_distinct_users),
                    "window_start": peak_start.isoformat(),
                    "window_end": peak_end.isoformat(),
                    "description": (
                        f"{max_window_count} failed logins from {ip} "
                        f"within {window_seconds}s window."
                    ),
                }
            )

        if len(max_distinct_users) >= spray_threshold:
            detections.append(
                {
                    "pattern": "password_spraying",
                    "severity": "high",
                    "source_ip": ip,
                    "target_account": None,
                    "attempt_count": max_window_count,
                    "distinct_accounts": len(max_distinct_users),
                    "window_start": peak_start.isoformat(),
                    "window_end": peak_end.isoformat(),
                    "description": (
                        f"IP {ip} targeted {len(max_distinct_users)} distinct accounts "
                        f"within {window_seconds}s window."
                    ),
                }
            )

    # 2. Distributed account targeting
    for username, evs in user_buckets.items():
        if username == "unknown":
            continue
        left = 0
        best_ips: set[str] = set()
        best_count = 0
        peak_start = evs[0]["timestamp"]
        peak_end = evs[0]["timestamp"]

        for right, ev in enumerate(evs):
            while (ev["timestamp"] - evs[left]["timestamp"]).total_seconds() > window_seconds:
                left += 1
            win = evs[left : right + 1]
            distinct_ips = {x["source_ip"] for x in win}
            if len(distinct_ips) >= 2 and len(win) > best_count:
                best_count = len(win)
                best_ips = distinct_ips
                peak_start = win[0]["timestamp"]
                peak_end = win[-1]["timestamp"]

        if best_count >= account_threshold and len(best_ips) >= 2:
            detections.append(
                {
                    "pattern": "distributed_account_targeting",
                    "severity": "critical",
                    "source_ip": None,
                    "target_account": username,
                    "attempt_count": best_count,
                    "distinct_accounts": 1,
                    "window_start": peak_start.isoformat(),
                    "window_end": peak_end.isoformat(),
                    "description": (
                        f"Account '{username}' suffered {best_count} failures across "
                        f"{len(best_ips)} source IPs."
                    ),
                }
            )

    top_offenders = [{"ip": ip, "failures": cnt} for ip, cnt in ip_totals.most_common(10)]
    return {
        "total_failures": len(failures),
        "suppressed_failures": suppressed,
        "unique_source_ips": len(ip_totals),
        "unique_accounts": len([u for u in user_buckets if u != "unknown"]),
        "detection_count": len(detections),
        "detections": detections,
        "top_offenders": top_offenders,
    }
