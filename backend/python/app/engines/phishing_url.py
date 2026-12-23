import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from app.engines.ssrf_guard import check_url_ssrf_safety

RISKY_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "click",
    "link",
    "work",
    "rest",
    "support",
    "country",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "rb.gy",
}

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "account",
    "secure",
    "update",
    "confirm",
    "password",
    "bank",
    "wallet",
    "suspend",
    "urgent",
    "invoice",
)

BRAND_TOKENS = (
    "paypal",
    "microsoft",
    "google",
    "apple",
    "amazon",
    "netflix",
    "github",
    "cloudflare",
    "dropbox",
    "chase",
    "wellsfargo",
)

CONFUSABLE_CHARS = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "@": "a",
    }
)


def _has_mixed_scripts(text: str) -> bool:
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif ord(ch) > 127:
            scripts.add("NON_ASCII")
    return len(scripts) > 1 or ("CYRILLIC" in scripts) or ("GREEK" in scripts)


def _add_indicator(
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


def risk_level_from_score(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    if score > 0:
        return "low"
    return "info"


async def trace_redirects_safely(url: str, max_hops: int = 5) -> list[dict[str, Any]]:
    hops: list[dict[str, Any]] = []
    current = url
    async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
        for _ in range(max_hops):
            ssrf = check_url_ssrf_safety(current, resolve_dns=True)
            if not ssrf.safe:
                hops.append(
                    {
                        "url": current,
                        "status_code": None,
                        "blocked": True,
                        "reason": ssrf.reason,
                    }
                )
                break
            try:
                res = await client.head(current)
                hops.append(
                    {
                        "url": current,
                        "status_code": res.status_code,
                        "blocked": False,
                        "reason": None,
                    }
                )
                location = res.headers.get("location")
                if res.status_code in {301, 302, 303, 307, 308} and location:
                    current = urljoin(current, location)
                else:
                    break
            except Exception as exc:
                hops.append(
                    {
                        "url": current,
                        "status_code": None,
                        "blocked": True,
                        "reason": f"Fetch aborted: {type(exc).__name__}",
                    }
                )
                break
    return hops


async def analyze_url(raw_url: str, *, inspect_redirects: bool = False) -> dict[str, Any]:
    normalized = raw_url.strip()
    if (
        normalized
        and "://" not in normalized
        and not normalized.startswith(("javascript:", "data:"))
    ):
        normalized = f"https://{normalized}"

    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    indicators: list[dict[str, Any]] = []
    score = 0

    if scheme not in {"http", "https"}:
        score += _add_indicator(
            indicators,
            code="UNSAFE_SCHEME",
            severity="critical",
            weight=60,
            title="Unsafe or unsupported URL scheme",
            explanation=f"Scheme '{scheme or 'empty'}' is blocked for safety.",
        )
        return {
            "input_url": raw_url,
            "normalized_url": normalized,
            "hostname": hostname,
            "scheme": scheme,
            "risk_score": min(100, score),
            "risk_level": risk_level_from_score(min(100, score)),
            "ssrf_safe": False,
            "ssrf_reason": f"Blocked scheme '{scheme}'.",
            "indicators": indicators,
            "redirects": [],
        }

    if not hostname:
        score += _add_indicator(
            indicators,
            code="MISSING_HOST",
            severity="high",
            weight=40,
            title="Missing hostname",
            explanation="URL does not contain a valid hostname.",
        )

    if "@" in parsed.netloc:
        score += _add_indicator(
            indicators,
            code="AT_OBFUSCATION",
            severity="high",
            weight=30,
            title="Credential/authority obfuscation ('@')",
            explanation=(
                "Attackers place decoy domains before '@' to mask the real destination host."
            ),
        )

    is_ip_literal = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        score += _add_indicator(
            indicators,
            code="IP_LITERAL_HOST",
            severity="high",
            weight=28,
            title="IP address used instead of domain name",
            explanation="Legitimate services rarely ask users to sign in via raw IP URLs.",
        )

    if scheme == "http":
        score += _add_indicator(
            indicators,
            code="NO_HTTPS",
            severity="medium",
            weight=14,
            title="Unencrypted HTTP connection",
            explanation="URL lacks TLS encryption (HTTPS).",
        )

    if "xn--" in hostname:
        score += _add_indicator(
            indicators,
            code="PUNYCODE_IDN",
            severity="high",
            weight=30,
            title="Punycode internationalised domain detected",
            explanation=(
                "Punycode domains (xn--) are frequently abused for lookalike homograph attacks."
            ),
        )

    if _has_mixed_scripts(hostname):
        score += _add_indicator(
            indicators,
            code="HOMOGRAPH_SCRIPT",
            severity="critical",
            weight=40,
            title="Mixed/non-Latin homograph characters in hostname",
            explanation="Hostname mixes scripts (e.g. Cyrillic/Greek with Latin) to spoof domains.",
        )

    labels = [lbl for lbl in hostname.split(".") if lbl]
    tld = labels[-1] if labels else ""
    if tld in RISKY_TLDS:
        score += _add_indicator(
            indicators,
            code="RISKY_TLD",
            severity="medium",
            weight=16,
            title=f"High-abuse top-level domain (.{tld})",
            explanation=f"The .{tld} TLD is disproportionately observed in phishing campaigns.",
        )

    if len(labels) >= 4 and not is_ip_literal:
        score += _add_indicator(
            indicators,
            code="DEEP_SUBDOMAIN",
            severity="medium",
            weight=14,
            title="Excessive subdomain nesting",
            explanation="Phishing URLs often bury a brand name inside multiple fake subdomains.",
        )

    if hostname in URL_SHORTENERS:
        score += _add_indicator(
            indicators,
            code="URL_SHORTENER",
            severity="medium",
            weight=15,
            title="URL shortening service hides final destination",
            explanation="Shortened links obscure the target domain until resolved.",
        )

    # Brand impersonation heuristic
    reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else hostname
    de_obf = hostname.translate(CONFUSABLE_CHARS)
    for brand in BRAND_TOKENS:
        if brand in de_obf and not (
            reg_domain == f"{brand}.com" or reg_domain == f"{brand}.org"
        ):
            score += _add_indicator(
                indicators,
                code="BRAND_IMPERSONATION",
                severity="high",
                weight=28,
                title=f"Potential '{brand}' brand impersonation",
                explanation=(
                    f"Hostname '{hostname}' references '{brand}' outside its canonical domain."
                ),
            )
            break

    full_path_query = f"{parsed.path}?{parsed.query}".lower()
    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_path_query]
    if matched_kw:
        score += _add_indicator(
            indicators,
            code="SUSPICIOUS_PATH_KEYWORDS",
            severity="low",
            weight=min(18, 6 * len(matched_kw)),
            title="Credential/urgency keywords in path or query",
            explanation=f"Detected keywords: {', '.join(matched_kw[:5])}",
        )

    if len(normalized) > 120:
        score += _add_indicator(
            indicators,
            code="LONG_URL",
            severity="low",
            weight=8,
            title="Unusually long URL",
            explanation=(
                "URLs exceeding 120 characters can obscure the true domain on small screens."
            ),
        )

    ssrf_static = check_url_ssrf_safety(normalized, resolve_dns=inspect_redirects)
    if not ssrf_static.safe and is_ip_literal:
        score += _add_indicator(
            indicators,
            code="INTERNAL_TARGET_URL",
            severity="high",
            weight=25,
            title="URL targets private, loopback, or metadata IP",
            explanation=ssrf_static.reason,
        )

    redirects: list[dict[str, Any]] = []
    if inspect_redirects:
        if ssrf_static.safe:
            redirects = await trace_redirects_safely(normalized)
        else:
            redirects = [
                {
                    "url": normalized,
                    "status_code": None,
                    "blocked": True,
                    "reason": ssrf_static.reason,
                }
            ]

    final_score = min(100, score)
    return {
        "input_url": raw_url,
        "normalized_url": normalized,
        "hostname": hostname,
        "scheme": scheme,
        "risk_score": final_score,
        "risk_level": risk_level_from_score(final_score),
        "ssrf_safe": ssrf_static.safe,
        "ssrf_reason": ssrf_static.reason,
        "indicators": indicators,
        "redirects": redirects,
    }


URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)


def extract_urls(text: str, limit: int = 20) -> list[str]:
    seen: list[str] = []
    for match in URL_EXTRACT_RE.findall(text):
        cleaned = match.rstrip(".,;:!")
        if cleaned not in seen:
            seen.append(cleaned)
        if len(seen) >= limit:
            break
    return seen
