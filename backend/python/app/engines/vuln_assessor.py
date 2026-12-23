from collections import Counter
from typing import Any

from app.core.config import Settings
from app.engines.vuln_database import match_local_cves, normalize_component
from app.integrations.nvd_client import search_nvd_cves


async def assess_assets(
    *,
    assets: list[dict[str, Any]],
    settings: Settings,
    use_nvd: bool = False,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    nvd_queries = 0

    for item in assets:
        asset_name = str(item["asset"]).strip()
        component = str(item["component"]).strip()
        version = item.get("version")
        source = str(item.get("source") or "inventory")

        local_matches = match_local_cves(
            asset=asset_name,
            component=component,
            version=version,
            source=source,
        )
        for match in local_matches:
            dedup_key = (asset_name, str(match["cve_id"]))
            if dedup_key not in seen:
                seen.add(dedup_key)
                findings.append(match)

        if use_nvd:
            nvd_queries += 1
            nvd_hits = await search_nvd_cves(
                settings,
                component=normalize_component(component),
                version=version,
            )
            for hit in nvd_hits:
                dedup_key = (asset_name, str(hit["cve_id"]))
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                findings.append(
                    {
                        "asset": asset_name,
                        "component": normalize_component(component),
                        "detected_version": version,
                        "confidence": "potential" if version else "unverified",
                        **hit,
                    }
                )

    sev_counts = Counter(f["severity"] for f in findings)
    conf_counts = Counter(f["confidence"] for f in findings)
    findings.sort(key=lambda f: (f.get("cvss_score") or 0.0), reverse=True)

    return {
        "asset_count": len(assets),
        "finding_count": len(findings),
        "nvd_queried": nvd_queries > 0,
        "severity_counts": dict(sev_counts),
        "confidence_counts": dict(conf_counts),
        "findings": findings,
    }
