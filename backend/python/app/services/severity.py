SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

_SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}


def normalize_severity(raw: str | None) -> str:
    lowered = (raw or "info").strip().lower()
    if lowered in _SEVERITY_RANK:
        return lowered
    if lowered in {"warn", "warning"}:
        return "medium"
    if lowered in {"error", "severe"}:
        return "high"
    return "info"


def severity_rank(raw: str | None) -> int:
    return _SEVERITY_RANK.get(normalize_severity(raw), len(SEVERITY_ORDER))
