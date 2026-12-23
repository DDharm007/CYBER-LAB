import re
from email.parser import Parser
from email.utils import parseaddr
from typing import Any

from app.engines.phishing_url import analyze_url, extract_urls, risk_level_from_score

URGENCY_CUES = (
    "urgent",
    "immediately",
    "verify your account",
    "suspended",
    "expire",
    "password reset",
    "unusual activity",
    "wire transfer",
    "gift card",
    "action required",
    "within 24 hours",
)

DANGEROUS_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".ps1",
    ".hta",
    ".iso",
    ".jar",
    ".lnk",
)

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(exe|scr|bat|cmd|js|vbs|ps1)\b",
    re.IGNORECASE,
)


def _extract_domain(addr: str) -> str:
    _, email_addr = parseaddr(addr)
    if "@" not in email_addr:
        return ""
    return email_addr.split("@", 1)[1].strip().lower().rstrip(">")


def _add(
    indicators: list[dict[str, Any]],
    *,
    code: str,
    severity: str,
    weight: int,
    title: str,
    explanation: str,
) -> int:
    indicators.append(
        {
            "code": code,
            "severity": severity,
            "weight": weight,
            "title": title,
            "explanation": explanation,
        }
    )
    return weight


async def analyze_email(
    *,
    raw_headers: str = "",
    subject: str = "",
    body: str = "",
    attachments: list[str] | None = None,
) -> dict[str, Any]:
    indicators: list[dict[str, Any]] = []
    score = 0

    parsed = Parser().parsestr(raw_headers) if raw_headers.strip() else None
    from_raw = parsed.get("From", "") if parsed else ""
    reply_to_raw = parsed.get("Reply-To", "") if parsed else ""
    return_path_raw = parsed.get("Return-Path", "") if parsed else ""
    auth_results = (parsed.get("Authentication-Results", "") if parsed else "").lower()
    effective_subject = subject or (parsed.get("Subject", "") if parsed else "")

    from_domain = _extract_domain(from_raw)
    reply_domain = _extract_domain(reply_to_raw)
    return_domain = _extract_domain(return_path_raw)

    if from_domain and reply_domain and from_domain != reply_domain:
        score += _add(
            indicators,
            code="REPLY_TO_MISMATCH",
            severity="high",
            weight=25,
            title="Reply-To domain differs from From domain",
            explanation=f"From '{from_domain}' replies route to '{reply_domain}'.",
        )

    if from_domain and return_domain and from_domain != return_domain:
        score += _add(
            indicators,
            code="RETURN_PATH_MISMATCH",
            severity="medium",
            weight=16,
            title="Return-Path domain mismatch",
            explanation=f"From '{from_domain}' differs from Return-Path '{return_domain}'.",
        )

    for proto in ("spf", "dkim", "dmarc"):
        if re.search(rf"{proto}=(fail|softfail|none)", auth_results):
            score += _add(
                indicators,
                code=f"{proto.upper()}_FAILED",
                severity="high" if proto != "spf" else "medium",
                weight=18 if proto != "spf" else 14,
                title=f"Email authentication check failed ({proto.upper()})",
                explanation=f"Authentication-Results reported {proto} failure or absence.",
            )

    display_name, _ = parseaddr(from_raw)
    if display_name and "@" in display_name and from_domain not in display_name.lower():
        score += _add(
            indicators,
            code="DISPLAY_NAME_SPOOF",
            severity="high",
            weight=22,
            title="Email address embedded in display name",
            explanation="Display name contains an email address differing from the sender domain.",
        )

    combined_text = f"{effective_subject}\n{body}".lower()
    matched_cues = [cue for cue in URGENCY_CUES if cue in combined_text]
    if matched_cues:
        score += _add(
            indicators,
            code="SOCIAL_ENGINEERING_CUES",
            severity="medium",
            weight=min(24, 8 * len(matched_cues)),
            title="Urgency or social-engineering language detected",
            explanation=f"Matched phrases: {', '.join(matched_cues[:5])}",
        )

    for filename in attachments or []:
        lower_name = filename.strip().lower()
        if DOUBLE_EXT_RE.search(lower_name):
            score += _add(
                indicators,
                code="DOUBLE_EXTENSION_ATTACHMENT",
                severity="critical",
                weight=35,
                title=f"Double-extension attachment '{filename}'",
                explanation="Disguised executable extensions are a common malware delivery tactic.",
            )
        elif any(lower_name.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            score += _add(
                indicators,
                code="DANGEROUS_ATTACHMENT",
                severity="high",
                weight=25,
                title=f"Potentially executable attachment '{filename}'",
                explanation="Attachment extension poses elevated execution risk.",
            )

    urls_found = extract_urls(f"{effective_subject}\n{body}")
    url_reports: list[dict[str, Any]] = []
    max_url_score = 0
    for url in urls_found:
        report = await analyze_url(url, inspect_redirects=False)
        url_reports.append(report)
        max_url_score = max(max_url_score, int(report["risk_score"]))

    if max_url_score >= 20:
        score += min(40, int(max_url_score * 0.6))
        _add(
            indicators,
            code="SUSPICIOUS_BODY_URLS",
            severity="high" if max_url_score >= 45 else "medium",
            weight=min(40, int(max_url_score * 0.6)),
            title="Suspicious URL(s) detected in message body",
            explanation=f"Highest URL risk score in message: {max_url_score}/100.",
        )

    final_score = min(100, score)
    return {
        "subject": effective_subject,
        "from_domain": from_domain or None,
        "reply_to_domain": reply_domain or None,
        "risk_score": final_score,
        "risk_level": risk_level_from_score(final_score),
        "indicators": indicators,
        "extracted_urls": url_reports,
    }
