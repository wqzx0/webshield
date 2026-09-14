from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _csv_set(name: str, default: set[str]) -> set[str]:
    raw_value = os.getenv(name)
    if raw_value is None:
        return set(default)
    return {item.strip() for item in raw_value.split(",") if item.strip()}


@dataclass(slots=True)
class WebShieldConfig:
    """Runtime settings for the protection layer."""

    env: str = os.getenv("WEBSHIELD_ENV", "development")
    admin_token: str | None = os.getenv("WEBSHIELD_ADMIN_TOKEN")
    database_path: Path = Path(os.getenv("WEBSHIELD_DB_PATH", "webshield.db"))

    rate_limit_requests: int = int(os.getenv("WEBSHIELD_RATE_LIMIT_REQUESTS", "100"))
    rate_limit_window_seconds: int = int(os.getenv("WEBSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60"))
    route_rate_limits: dict[str, tuple[int, int]] = field(
        default_factory=lambda: {
            "/login": (10, 60),
            "/api/data": (60, 60),
        }
    )

    violation_threshold: int = int(os.getenv("WEBSHIELD_VIOLATION_THRESHOLD", "5"))
    violation_window_seconds: int = int(os.getenv("WEBSHIELD_VIOLATION_WINDOW_SECONDS", "60"))
    temporary_block_seconds: int = int(os.getenv("WEBSHIELD_TEMPORARY_BLOCK_SECONDS", "600"))

    max_request_size: int = int(os.getenv("WEBSHIELD_MAX_REQUEST_SIZE", str(2 * 1024 * 1024)))
    allowed_methods: set[str] = field(
        default_factory=lambda: _csv_set(
            "WEBSHIELD_ALLOWED_METHODS",
            {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"},
        )
    )

    allowlist: set[str] = field(
        default_factory=lambda: _csv_set("WEBSHIELD_ALLOWLIST", {"127.0.0.1", "::1"})
    )
    blocklist: set[str] = field(default_factory=lambda: _csv_set("WEBSHIELD_BLOCKLIST", set()))
    trust_proxy_headers: bool = os.getenv("WEBSHIELD_TRUST_PROXY_HEADERS", "true").lower() == "true"

    suspicious_threshold: int = int(os.getenv("WEBSHIELD_SUSPICIOUS_THRESHOLD", "3"))
    high_risk_threshold: int = int(os.getenv("WEBSHIELD_HIGH_RISK_THRESHOLD", "6"))
    block_high_risk_requests: bool = os.getenv("WEBSHIELD_BLOCK_HIGH_RISK", "true").lower() == "true"

    csp: str = os.getenv("WEBSHIELD_CSP", "default-src 'self'; frame-ancestors 'none'")
    x_content_type_options: str = "nosniff"
    referrer_policy: str = os.getenv("WEBSHIELD_REFERRER_POLICY", "no-referrer")
    permissions_policy: str = os.getenv(
        "WEBSHIELD_PERMISSIONS_POLICY",
        "camera=(), microphone=(), geolocation=()",
    )
    x_frame_options: str = os.getenv("WEBSHIELD_X_FRAME_OPTIONS", "DENY")
    enable_hsts: bool = os.getenv("WEBSHIELD_ENABLE_HSTS", "false").lower() == "true"
    hsts: str = os.getenv("WEBSHIELD_HSTS", "max-age=31536000; includeSubDomains")

    admin_stats_path: str = os.getenv("WEBSHIELD_ADMIN_STATS_PATH", "/_webshield/stats")


settings = WebShieldConfig()
