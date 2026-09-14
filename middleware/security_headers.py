from __future__ import annotations

from collections.abc import Awaitable, Callable

from config import WebShieldConfig


Message = dict[str, object]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
Scope = dict[str, object]


class SecurityHeadersMiddleware:
    """Add common defensive HTTP response headers."""

    def __init__(self, app, config: WebShieldConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                configured = {
                    b"content-security-policy": self.config.csp.encode(),
                    b"x-content-type-options": self.config.x_content_type_options.encode(),
                    b"referrer-policy": self.config.referrer_policy.encode(),
                    b"permissions-policy": self.config.permissions_policy.encode(),
                    b"x-frame-options": self.config.x_frame_options.encode(),
                }
                if self.config.enable_hsts:
                    configured[b"strict-transport-security"] = self.config.hsts.encode()

                existing = {name.lower() for name, _value in headers}
                for name, value in configured.items():
                    if name not in existing:
                        headers.append((name, value))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)
