import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "secret",
    "jwt_secret_key",
    "api_key",
    "nvd_api_key",
    "cookie",
    "x-internal-token",
    "rust_internal_token",
}

REDACTED = "[REDACTED]"


def redact_value(key: str, value: Any) -> Any:
    lowered = key.lower()
    if any(sensitive in lowered for sensitive in SENSITIVE_KEYS):
        return REDACTED
    if isinstance(value, dict):
        return {k: redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(key, item) for item in value]
    return value


class SecretRedactingFilter(logging.Filter):
    """Redacts sensitive keys from log record extras before serialization."""

    def filter(self, record: logging.LogRecord) -> bool:
        for attr in list(record.__dict__.keys()):
            lowered = attr.lower()
            if any(sensitive in lowered for sensitive in SENSITIVE_KEYS):
                setattr(record, attr, REDACTED)
            elif attr == "extra_data" and isinstance(record.__dict__[attr], dict):
                record.__dict__[attr] = {
                    k: redact_value(str(k), v) for k, v in record.__dict__[attr].items()
                }
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = getattr(record, "request_id", None)
        if request_id:
            payload["request_id"] = request_id
        extra_data = getattr(record, "extra_data", None)
        if isinstance(extra_data, dict):
            payload["data"] = {k: redact_value(str(k), v) for k, v in extra_data.items()}
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(level.upper())

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(SecretRedactingFilter())

    root.handlers.clear()
    root.addHandler(handler)
