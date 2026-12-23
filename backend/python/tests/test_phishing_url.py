import pytest
from app.engines.phishing_url import analyze_url
from app.engines.ssrf_guard import check_url_ssrf_safety


def test_ssrf_guard_blocks_internal_metadata_and_schemes() -> None:
    assert check_url_ssrf_safety("http://127.0.0.1/admin", resolve_dns=False).safe is False
    assert check_url_ssrf_safety("http://169.254.169.254/latest", resolve_dns=False).safe is False
    assert check_url_ssrf_safety("http://10.0.0.5/internal", resolve_dns=False).safe is False
    assert check_url_ssrf_safety("file:///etc/passwd", resolve_dns=False).safe is False
    assert check_url_ssrf_safety("javascript:alert(1)", resolve_dns=False).safe is False
    assert check_url_ssrf_safety("http://localhost:8000", resolve_dns=False).safe is False


@pytest.mark.asyncio
async def test_phishing_url_detects_indicators_and_clean_url() -> None:
    clean = await analyze_url("https://example.org/docs")
    assert clean["risk_score"] == 0
    assert clean["risk_level"] == "info"

    suspicious = await analyze_url(
        "http://paypa1-security.verify.account.example.xyz/login?confirm=true"
    )
    codes = {i["code"] for i in suspicious["indicators"]}
    assert "NO_HTTPS" in codes
    assert "RISKY_TLD" in codes
    assert "DEEP_SUBDOMAIN" in codes
    assert "BRAND_IMPERSONATION" in codes
    assert suspicious["risk_score"] >= 45

    puny = await analyze_url("https://xn--pple-43d.com/login")
    assert any(i["code"] == "PUNYCODE_IDN" for i in puny["indicators"])

    ip_url = await analyze_url("http://192.168.1.25/login")
    assert any(i["code"] == "IP_LITERAL_HOST" for i in ip_url["indicators"])
    assert ip_url["ssrf_safe"] is False

    bad_scheme = await analyze_url("javascript:alert(1)")
    assert bad_scheme["risk_level"] == "high" or bad_scheme["risk_level"] == "critical"
