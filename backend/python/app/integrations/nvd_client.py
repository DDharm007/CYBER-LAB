from typing import Any

import httpx

from app.core.config import Settings

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


async def search_nvd_cves(
    settings: Settings,
    *,
    component: str,
    version: str | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Queries NVD API v2.0 with a short timeout and graceful offline fallback."""
    keyword = f"{component} {version}".strip() if version else component
    headers = {"Accept": "application/json"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            res = await client.get(
                NVD_API_URL,
                params={"keywordSearch": keyword, "resultsPerPage": limit},
                headers=headers,
            )
            if res.status_code != 200:
                return []
            data = res.json()
    except Exception:
        return []

    parsed: list[dict[str, Any]] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        desc_list = cve.get("descriptions", [])
        desc = next((d.get("value", "") for d in desc_list if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        cvss_score: float | None = None
        severity = "medium"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if arr:
                cvss_data = arr[0].get("cvssData", {})
                raw_score = cvss_data.get("baseScore")
                if raw_score is not None:
                    cvss_score = float(raw_score)
                    severity = str(cvss_data.get("baseSeverity", "MEDIUM")).lower()
                break
        parsed.append(
            {
                "cve_id": cve_id,
                "title": desc[:200] or f"NVD advisory {cve_id}",
                "severity": severity
                if severity in {"critical", "high", "medium", "low"}
                else "medium",
                "cvss_score": cvss_score,
                "remediation": f"Review vendor advisory and NVD entry for {cve_id}.",
                "references": {
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "source": "nvd_api",
                },
            }
        )
    return parsed
