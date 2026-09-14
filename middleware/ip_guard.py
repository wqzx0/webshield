from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from config import WebShieldConfig
from storage.database import WebShieldDatabase


@dataclass(slots=True)
class ViolationWindow:
    first_seen: datetime
    last_seen: datetime
    count: int


class IPGuard:
    """Apply configured IP rules and temporary blocking."""

    def __init__(self, config: WebShieldConfig, database: WebShieldDatabase) -> None:
        self.config = config
        self.database = database
        self._violations: dict[str, ViolationWindow] = {}

    def is_allowlisted(self, ip_address: str) -> bool:
        return ip_address in self.config.allowlist

    def is_blocklisted(self, ip_address: str) -> bool:
        return ip_address in self.config.blocklist

    def active_temporary_block(self, ip_address: str):
        return self.database.get_active_block(ip_address)

    def record_violation(self, ip_address: str, reason: str) -> bool:
        """Track repeated violations. Returns True when a temp block is created."""

        if self.is_allowlisted(ip_address):
            return False

        now = datetime.now(UTC)
        window = self._violations.get(ip_address)
        if window is None or (now - window.first_seen).total_seconds() > self.config.violation_window_seconds:
            window = ViolationWindow(first_seen=now, last_seen=now, count=0)

        window.count += 1
        window.last_seen = now
        self._violations[ip_address] = window

        if window.count < self.config.violation_threshold:
            return False

        expires_at = now + timedelta(seconds=self.config.temporary_block_seconds)
        self.database.save_temporary_block(
            ip_address=ip_address,
            reason=reason,
            first_violation=window.first_seen,
            last_violation=window.last_seen,
            violation_count=window.count,
            block_expires_at=expires_at,
        )
        return True
