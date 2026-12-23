import ipaddress
import json
import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
)
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\s\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")

DETECTION_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "FAILED_LOGIN",
        "medium",
        re.compile(
            r"(failed password|authentication failure|invalid user|login failed|access denied)",
            re.IGNORECASE,
        ),
        "Failed authentication attempt",
    ),
    (
        "SQL_INJECTION_PROBE",
        "high",
        re.compile(
            r"(union\s+select|or\s+1\s*=\s*1|'--|\bsleep\(\d|information_schema)",
            re.IGNORECASE,
        ),
        "Possible SQL injection probe",
    ),
    (
        "XSS_PROBE",
        "high",
        re.compile(r"(<script|%3cscript|javascript:|onerror\s*=)", re.IGNORECASE),
        "Possible XSS probe",
    ),
    (
        "PATH_TRAVERSAL",
        "high",
        re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|/etc/shadow)", re.IGNORECASE),
        "Path traversal or sensitive file access attempt",
    ),
    (
        "SENSITIVE_PATH_PROBE",
        "medium",
        re.compile(
            r"(/\.env|/wp-admin|/wp-login\.php|/phpmyadmin|/\.git/config|/admin/config)",
            re.IGNORECASE,
        ),
        "Sensitive endpoint reconnaissance",
    ),
    (
        "PRIVILEGE_ANOMALY",
        "medium",
        re.compile(
            r"(sudo:.*incorrect password|command not allowed|pam_unix.*failure)",
            re.IGNORECASE,
        ),
        "Privilege escalation or sudo failure",
    ),
]


def _valid_ips(text: str) -> list[str]:
    ips: list[str] = []
    for candidate in IP_RE.findall(text):
        try:
            ipaddress.IPv4Address(candidate)
            ips.append(candidate)
        except ValueError:
            continue
    return ips


def _normalize_ts(raw: str | None) -> str | None:
    if not raw:
        return None
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(raw.strip(), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC).isoformat()
        except ValueError:
            continue
    try:
        dt = datetime.strptime(f"{datetime.now(UTC).year} {raw.strip()}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=UTC).isoformat()
    except ValueError:
        return None


def detect_log_format(sample_lines: list[str]) -> str:
    scores = Counter[str]()
    for line in sample_lines[:50]:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                json.loads(stripped)
                scores["jsonl"] += 1
                continue
            except Exception:
                pass
        if NGINX_RE.match(stripped):
            scores["nginx_combined"] += 1
        elif SYSLOG_RE.match(stripped):
            scores["syslog"] += 1
        else:
            scores["generic"] += 1
    if not scores:
        return "generic"
    return scores.most_common(1)[0][0]


def analyze_log_lines(
    lines: Iterable[str],
    *,
    max_findings: int = 200,
) -> dict[str, Any]:
    sample: list[str] = []
    total_lines = 0
    parsed_lines = 0
    failed_logins = 0
    ip_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    timeline_buckets: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        total_lines += 1
        if not line.strip():
            continue
        parsed_lines += 1
        if len(sample) < 50:
            sample.append(line)

        ts_iso: str | None = None
        message = line
        ips = _valid_ips(line)

        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                ts_iso = _normalize_ts(
                    str(obj.get("timestamp") or obj.get("time") or obj.get("ts") or "")
                )
                message = str(obj.get("message") or obj.get("msg") or line)
                if obj.get("ip") or obj.get("source_ip"):
                    ips = _valid_ips(str(obj.get("ip") or obj.get("source_ip"))) + ips
            except Exception:
                pass
        elif m := NGINX_RE.match(stripped):
            ts_iso = _normalize_ts(m.group("ts"))
            message = f"{m.group('method')} {m.group('path')} -> {m.group('status')}"
            ips = _valid_ips(m.group("ip"))
        elif m := SYSLOG_RE.match(stripped):
            ts_iso = _normalize_ts(m.group("ts"))
            message = m.group("msg")
        elif m := ISO_TS_RE.search(stripped):
            ts_iso = _normalize_ts(m.group(1))

        for ip in ips:
            ip_counts[ip] += 1

        bucket_key = ts_iso[:13] + ":00Z" if ts_iso and len(ts_iso) >= 13 else "undated"
        timeline_buckets[bucket_key] += 1

        line_sev = "info"
        matched_rules: list[tuple[str, str, str]] = []
        searchable = unquote(line)
        for rule_id, sev, pattern, desc in DETECTION_PATTERNS:
            if pattern.search(searchable):
                matched_rules.append((rule_id, sev, desc))
                rule_counts[rule_id] += 1
                if rule_id == "FAILED_LOGIN":
                    failed_logins += 1
                if sev == "high" or (sev == "medium" and line_sev == "info"):
                    line_sev = sev

        severity_counts[line_sev] += 1

        if matched_rules and len(findings) < max_findings:
            top_rule, top_sev, top_desc = matched_rules[0]
            findings.append(
                {
                    "line_number": line_no,
                    "timestamp": ts_iso,
                    "rule_id": top_rule,
                    "severity": top_sev,
                    "description": top_desc,
                    "source_ip": ips[0] if ips else None,
                    "message": message[:320],
                }
            )

    detected_format = detect_log_format(sample)
    timeline = [
        {"bucket": bucket, "count": count}
        for bucket, count in sorted(timeline_buckets.items())
    ]
    top_ips = [{"ip": ip, "count": count} for ip, count in ip_counts.most_common(10)]

    return {
        "detected_format": detected_format,
        "total_lines": total_lines,
        "parsed_lines": parsed_lines,
        "failed_logins": failed_logins,
        "suspicious_events": sum(rule_counts.values()),
        "unique_ips": len(ip_counts),
        "severity_counts": dict(severity_counts),
        "rule_counts": dict(rule_counts),
        "top_ips": top_ips,
        "timeline": timeline,
        "findings": findings,
    }
