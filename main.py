from __future__ import annotations

from fastapi import FastAPI, Header, HTTPException, Request

from config import WebShieldConfig, settings
from middleware.request_filter import WebShieldMiddleware
from middleware.security_headers import SecurityHeadersMiddleware
from storage.database import WebShieldDatabase


def register_routes(app: FastAPI, config: WebShieldConfig, database: WebShieldDatabase) -> None:
    """Register protected application routes and admin statistics endpoint."""

    @app.get("/")
    async def home() -> dict[str, str]:
        return {
            "app": "WebShield",
            "message": "Application protected by WebShield.",
        }

    @app.post("/login")
    async def login() -> dict[str, str]:
        return {
            "message": "Request accepted. Add real authentication in your application layer.",
        }

    @app.get("/api/status")
    async def api_status() -> dict[str, str]:
        return {"status": "ok", "protection": "enabled"}

    @app.get("/api/data")
    async def api_data() -> dict[str, object]:
        return {
            "items": [
                {"id": 1, "name": "audit-log"},
                {"id": 2, "name": "security-event"},
            ]
        }

    @app.post("/contact")
    async def contact(request: Request) -> dict[str, str]:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            await request.json()
        else:
            await request.body()
        return {"message": "Demo contact message accepted."}

    @app.get(config.admin_stats_path)
    async def admin_stats(x_webshield_admin_token: str | None = Header(default=None)):
        if not config.admin_token or x_webshield_admin_token != config.admin_token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return database.statistics()


def create_app(config: WebShieldConfig | None = None) -> FastAPI:
    """Create the protected application."""

    active_config = config or settings
    database = WebShieldDatabase(active_config.database_path)

    app = FastAPI(
        title="WebShield",
        description="Lightweight defensive website protection layer.",
        version="1.0.0",
        docs_url="/docs" if active_config.env == "development" else None,
        redoc_url="/redoc" if active_config.env == "development" else None,
    )
    app.state.webshield_config = active_config
    app.state.webshield_database = database

    register_routes(app, active_config, database)
    app.add_middleware(WebShieldMiddleware, config=active_config)
    app.add_middleware(SecurityHeadersMiddleware, config=active_config)
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
