from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from starlette.responses import JSONResponse, PlainTextResponse

from config import WebShieldConfig
from middleware.ip_guard import IPGuard
from middleware.rate_limit import RateLimiter
from security.detector import RequestDetector
from storage.database import WebShieldDatabase


Message = dict[str, object]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
Scope = dict[str, object]


class WebShieldMiddleware:
    """Validate, score, rate-limit, and log incoming HTTP requests."""

    def __init__(self, app, config: WebShieldConfig) -> None:
        self.app = app
        self.config = config
        self.database = WebShieldDatabase(config.database_path)
        self.rate_limiter = RateLimiter(
            global_limit=(config.rate_limit_requests, config.rate_limit_window_seconds),
            route_limits=config.route_rate_limits,
        )
        self.ip_guard = IPGuard(config, self.database)
        self.detector = RequestDetector()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        start = time.perf_counter()
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        headers = self._headers_from_scope(scope)
        ip_address = self._client_ip(scope, headers)
        user_agent = headers.get("user-agent", "")
        status_code = 500
        risk_score = 0
        reason = "normal"
        action = "allowed"

        async def finish_response(response, response_action: str, response_reason: str, score: int) -> None:
            nonlocal status_code
            status_code = response.status_code
            response_time_ms = (time.perf_counter() - start) * 1000
            self.database.log_event(
                ip_address=ip_address,
                method=method,
                path=path,
                status_code=status_code,
                user_agent=user_agent[:512],
                risk_score=score,
                detection_reason=response_reason,
                block_action=response_action,
                response_time_ms=response_time_ms,
            )
            await response(scope, receive, send)

        if self.ip_guard.is_blocklisted(ip_address):
            await finish_response(
                PlainTextResponse("Forbidden", status_code=403),
                "blocked",
                "manual-blocklist",
                0,
            )
            return

        active_block = self.ip_guard.active_temporary_block(ip_address)
        if active_block is not None:
            await finish_response(
                PlainTextResponse("Forbidden", status_code=403),
                "temporary_blocked",
                str(active_block["reason"]),
                0,
            )
            return

        if method not in self.config.allowed_methods:
            await finish_response(
                PlainTextResponse("Method Not Allowed", status_code=405),
                "blocked",
                "method-not-allowed",
                1,
            )
            return

        content_length = self._safe_content_length(headers.get("content-length"))
        if content_length is not None and content_length > self.config.max_request_size:
            await finish_response(
                PlainTextResponse("Payload Too Large", status_code=413),
                "blocked",
                "request-too-large",
                0,
            )
            return

        body, body_too_large = await self._read_body(receive)
        if body_too_large:
            await finish_response(
                PlainTextResponse("Payload Too Large", status_code=413),
                "blocked",
                "request-too-large",
                0,
            )
            return

        allowlisted = self.ip_guard.is_allowlisted(ip_address)
        if not allowlisted:
            allowed, retry_after = await self.rate_limiter.check(ip_address, path)
            if not allowed:
                response = JSONResponse(
                    {"detail": "Too many requests"},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
                await finish_response(response, "rate_limited", "rate-limit", 0)
                return

        detection = self.detector.inspect(
            path=path,
            query_string=str(scope.get("query_string", b"").decode("latin-1")),
            headers=headers,
            body=body,
        )
        risk_score = detection.risk_score
        reason = detection.summary

        if risk_score >= self.config.suspicious_threshold and not allowlisted:
            created_block = self.ip_guard.record_violation(ip_address, reason)
            if created_block:
                await finish_response(
                    PlainTextResponse("Forbidden", status_code=403),
                    "temporary_blocked",
                    reason,
                    risk_score,
                )
                return

        if (
            risk_score >= self.config.high_risk_threshold
            and self.config.block_high_risk_requests
            and not allowlisted
        ):
            await finish_response(
                PlainTextResponse("Forbidden", status_code=403),
                "blocked",
                reason,
                risk_score,
            )
            return

        request_messages = [{"type": "http.request", "body": body, "more_body": False}]

        async def replay_receive() -> Message:
            if request_messages:
                return request_messages.pop(0)
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send_with_logging(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
            await send(message)

        try:
            await self.app(scope, replay_receive, send_with_logging)
        finally:
            response_time_ms = (time.perf_counter() - start) * 1000
            if risk_score >= self.config.suspicious_threshold and action == "allowed":
                action = "observed"
            self.database.log_event(
                ip_address=ip_address,
                method=method,
                path=path,
                status_code=status_code,
                user_agent=user_agent[:512],
                risk_score=risk_score,
                detection_reason=reason,
                block_action=action,
                response_time_ms=response_time_ms,
            )

    async def _read_body(self, receive: Receive) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message.get("type") != "http.request":
                break
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                size += len(chunk)
                if size > self.config.max_request_size:
                    return b"".join(chunks), True
                chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks), False

    def _headers_from_scope(self, scope: Scope) -> dict[str, str]:
        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1")
            headers[name] = value
        return headers

    def _client_ip(self, scope: Scope, headers: dict[str, str]) -> str:
        if self.config.trust_proxy_headers:
            forwarded_for = headers.get("x-forwarded-for")
            if forwarded_for:
                return forwarded_for.split(",")[0].strip()

        client = scope.get("client")
        if isinstance(client, tuple) and client:
            return str(client[0])
        return "unknown"

    def _safe_content_length(self, value: str | None) -> int | None:
        if value is None:
            return None
        try:
            return int(value)
        except ValueError:
            return self.config.max_request_size + 1
