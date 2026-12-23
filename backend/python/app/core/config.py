import secrets
import warnings
from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "testing", "production"] = "development"
    app_name: str = "CYBER//LAB"
    app_version: str = "1.0.0"
    log_level: str = "INFO"

    database_url: str = "sqlite:///./cyberlab_dev.db"

    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)

    rust_engine_url: str = "http://127.0.0.1:8090"
    rust_internal_token: str = ""

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080"
    allowed_scan_cidrs: str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    fim_allowed_roots: str = ""
    max_upload_bytes: int = Field(default=10_485_760, ge=1024)
    rate_limit_auth_per_min: int = Field(default=20, ge=1)

    nvd_api_key: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_cidr_list(self) -> list[str]:
        return [cidr.strip() for cidr in self.allowed_scan_cidrs.split(",") if cidr.strip()]

    @property
    def fim_allowed_root_list(self) -> list[str]:
        return [root.strip() for root in self.fim_allowed_roots.split(",") if root.strip()]

    @model_validator(mode="after")
    def validate_secret_key(self) -> "Settings":
        weak_values = {
            "",
            "replace-with-a-cryptographically-random-secret-at-least-32-chars",
            "changeme",
            "secret",
        }
        if self.app_env == "production":
            if self.jwt_secret_key in weak_values or len(self.jwt_secret_key) < 32:
                raise ValueError(
                    "JWT_SECRET_KEY must be set to a cryptographically strong value "
                    "of at least 32 characters in production."
                )
        elif self.jwt_secret_key in weak_values:
            self.jwt_secret_key = secrets.token_urlsafe(48)
            if self.app_env == "development":
                warnings.warn(
                    "JWT_SECRET_KEY not configured; generated an ephemeral secret for development.",
                    stacklevel=2,
                )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
