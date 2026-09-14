from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class WebShieldDatabase:
    """Small SQLite wrapper using parameterized SQL for every operation."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    user_agent TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    detection_reason TEXT NOT NULL,
                    block_action TEXT NOT NULL,
                    response_time_ms REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS temporary_blocks (
                    ip_address TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    first_violation TEXT NOT NULL,
                    last_violation TEXT NOT NULL,
                    violation_count INTEGER NOT NULL,
                    block_expires_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS request_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(ip_address);
                CREATE INDEX IF NOT EXISTS idx_events_path ON security_events(path);
                CREATE INDEX IF NOT EXISTS idx_request_stats_timestamp ON request_stats(timestamp);
                CREATE INDEX IF NOT EXISTS idx_request_stats_ip ON request_stats(ip_address);
                """
            )

    def log_event(
        self,
        *,
        ip_address: str,
        method: str,
        path: str,
        status_code: int,
        user_agent: str,
        risk_score: int,
        detection_reason: str,
        block_action: str,
        response_time_ms: float,
    ) -> None:
        timestamp = datetime.now(UTC).isoformat()
        with self._lock, self.connect() as connection:
            connection.execute(
                """
                INSERT INTO security_events (
                    timestamp, ip_address, method, path, status_code, user_agent,
                    risk_score, detection_reason, block_action, response_time_ms
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    ip_address,
                    method,
                    path,
                    status_code,
                    user_agent,
                    risk_score,
                    detection_reason,
                    block_action,
                    response_time_ms,
                ),
            )
            connection.execute(
                """
                INSERT INTO request_stats (timestamp, ip_address, method, path, status_code)
                VALUES (?, ?, ?, ?, ?)
                """,
                (timestamp, ip_address, method, path, status_code),
            )

    def save_temporary_block(
        self,
        *,
        ip_address: str,
        reason: str,
        first_violation: datetime,
        last_violation: datetime,
        violation_count: int,
        block_expires_at: datetime,
    ) -> None:
        with self._lock, self.connect() as connection:
            connection.execute(
                """
                INSERT INTO temporary_blocks (
                    ip_address, reason, first_violation, last_violation,
                    violation_count, block_expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    reason = excluded.reason,
                    last_violation = excluded.last_violation,
                    violation_count = excluded.violation_count,
                    block_expires_at = excluded.block_expires_at
                """,
                (
                    ip_address,
                    reason,
                    first_violation.isoformat(),
                    last_violation.isoformat(),
                    violation_count,
                    block_expires_at.isoformat(),
                ),
            )

    def remove_expired_blocks(self) -> int:
        now = datetime.now(UTC).isoformat()
        with self._lock, self.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM temporary_blocks WHERE block_expires_at <= ?",
                (now,),
            )
            return int(cursor.rowcount)

    def get_active_block(self, ip_address: str) -> sqlite3.Row | None:
        self.remove_expired_blocks()
        now = datetime.now(UTC).isoformat()
        with self._lock, self.connect() as connection:
            return connection.execute(
                """
                SELECT *
                FROM temporary_blocks
                WHERE ip_address = ? AND block_expires_at > ?
                """,
                (ip_address, now),
            ).fetchone()

    def fetch_recent_events(self, limit: int = 50) -> list[sqlite3.Row]:
        with self._lock, self.connect() as connection:
            return list(
                connection.execute(
                    """
                    SELECT *
                    FROM security_events
                    ORDER BY timestamp DESC, id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            )

    def _single_count(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._lock, self.connect() as connection:
            row = connection.execute(sql, tuple(params)).fetchone()
            return int(row["count"])

    def statistics(self) -> dict[str, Any]:
        one_hour_ago = datetime.now(UTC).timestamp() - 3600
        one_hour_iso = datetime.fromtimestamp(one_hour_ago, UTC).isoformat()
        self.remove_expired_blocks()

        with self._lock, self.connect() as connection:
            total = connection.execute(
                "SELECT COUNT(*) AS count FROM request_stats"
            ).fetchone()["count"]
            last_hour = connection.execute(
                "SELECT COUNT(*) AS count FROM request_stats WHERE timestamp >= ?",
                (one_hour_iso,),
            ).fetchone()["count"]
            blocked = connection.execute(
                """
                SELECT COUNT(*) AS count
                FROM security_events
                WHERE block_action IN ('blocked', 'temporary_blocked', 'rate_limited')
                """
            ).fetchone()["count"]
            active_blocks = connection.execute(
                "SELECT COUNT(*) AS count FROM temporary_blocks"
            ).fetchone()["count"]

            grouped_queries = {
                "response_codes": """
                    SELECT status_code AS label, COUNT(*) AS count
                    FROM request_stats
                    GROUP BY status_code
                    ORDER BY count DESC
                    LIMIT 10
                """,
                "targeted_paths": """
                    SELECT path AS label, COUNT(*) AS count
                    FROM request_stats
                    GROUP BY path
                    ORDER BY count DESC
                    LIMIT 10
                """,
                "rule_matches": """
                    SELECT detection_reason AS label, COUNT(*) AS count
                    FROM security_events
                    WHERE detection_reason <> 'normal'
                    GROUP BY detection_reason
                    ORDER BY count DESC
                    LIMIT 10
                """,
                "top_client_ips": """
                    SELECT ip_address AS label, COUNT(*) AS count
                    FROM request_stats
                    GROUP BY ip_address
                    ORDER BY count DESC
                    LIMIT 10
                """,
            }
            groups = {
                key: [dict(row) for row in connection.execute(sql).fetchall()]
                for key, sql in grouped_queries.items()
            }

        return {
            "total_requests": int(total),
            "requests_last_hour": int(last_hour),
            "requests_blocked": int(blocked),
            "current_temporary_blocks": int(active_blocks),
            **groups,
        }
