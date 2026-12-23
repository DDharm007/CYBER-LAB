import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

COMPONENT_ALIASES = {
    "httpd": "apache",
    "apache2": "apache",
    "apache http server": "apache",
    "postgres": "postgresql",
    "psql": "postgresql",
    "node": "nodejs",
    "node.js": "nodejs",
    "ssh": "openssh",
    "sshd": "openssh",
    "log4j2": "log4j",
    "spring-framework": "spring",
    "springframework": "spring",
}

VERSION_NUM_RE = re.compile(r"\d+")


@lru_cache(maxsize=1)
def load_cve_catalog() -> list[dict[str, Any]]:
    path = Path(__file__).parent / "data" / "cve_catalog.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def normalize_component(raw: str) -> str:
    cleaned = raw.strip().lower()
    return COMPONENT_ALIASES.get(cleaned, cleaned)


def parse_version_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    parts = [int(n) for n in VERSION_NUM_RE.findall(version)]
    if not parts:
        return None
    return tuple(parts[:4])


def is_version_below(detected: tuple[int, ...], threshold: tuple[int, ...]) -> bool:
    length = max(len(detected), len(threshold))
    d_pad = detected + (0,) * (length - len(detected))
    t_pad = threshold + (0,) * (length - len(threshold))
    return d_pad < t_pad


def match_local_cves(
    *,
    asset: str,
    component: str,
    version: str | None,
    source: str = "inventory",
) -> list[dict[str, Any]]:
    norm = normalize_component(component)
    detected_tuple = parse_version_tuple(version)
    matches: list[dict[str, Any]] = []

    for entry in load_cve_catalog():
        if entry["component"] != norm:
            continue
        threshold_tuple = parse_version_tuple(entry.get("affected_below"))
        if detected_tuple is None:
            confidence = "potential"
        elif source == "banner":
            if threshold_tuple and is_version_below(detected_tuple, threshold_tuple):
                confidence = "unverified"
            else:
                continue
        elif threshold_tuple and is_version_below(detected_tuple, threshold_tuple):
            confidence = "confirmed"
        else:
            continue

        matches.append(
            {
                "asset": asset,
                "component": norm,
                "detected_version": version,
                "cve_id": entry["cve_id"],
                "title": entry["title"],
                "severity": entry["severity"],
                "cvss_score": entry["cvss_score"],
                "confidence": confidence,
                "remediation": entry["remediation"],
                "references": {"url": entry["reference"], "source": "local_catalog"},
            }
        )
    return matches
