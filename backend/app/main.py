"""
RECOON Backend - FastAPI Application
Main entry point for the API server
"""

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger


class _HealthFilter(logging.Filter):
    """Suppress noisy read-only 2xx access log lines — keep POSTs, errors, and WebSocket."""
    _SILENT_METHODS = ('"GET ', '"OPTIONS ', '"HEAD ')

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        is_readonly = any(m in msg for m in self._SILENT_METHODS)
        is_success = '" 2' in msg
        return not (is_readonly and is_success)


def _install_health_filter() -> None:
    """Apply filter to all uvicorn.access handlers (safe to call multiple times)."""
    log = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _HealthFilter) for f in log.filters):
        log.addFilter(_HealthFilter())


from app.config import get_settings
from app.api.routes import auth, scan, health, vms, notifications as notifications_routes
from app.api.routes import settings as settings_routes
from app.api.routes import tools as tools_routes
from app.api.websocket import router as ws_router, setup_notification_callback
from app.core.state import app_state
from app.db.database import init_db, close_db, AsyncSessionLocal
from app.db import crud
from app.core.auth import hash_password


settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    """Application lifespan manager."""
    _install_health_filter()
    logger.info("Starting RECOON Backend...")

    # Initialize database
    await init_db()

    # Seed default users
    async with AsyncSessionLocal() as db:
        await crud.seed_default_users(db, hash_password)

    # Initialize application state (BackgroundExecutor + DockerManager)
    app_state.initialize()

    # Set up WebSocket notification callback
    setup_notification_callback()

    # Start NyxStrike HTTP client
    from app.services.nyxstrike_client import nyxstrike_client
    import asyncio
    asyncio.create_task(nyxstrike_client.start())

    logger.info(f"RECOON Backend started on {settings.host}:{settings.port}")

    yield

    # Shutdown
    logger.info("Shutting down RECOON Backend...")
    from app.services.nyxstrike_client import nyxstrike_client
    nyxstrike_client.stop()
    app_state.shutdown()
    await close_db()
    logger.info("RECOON Backend stopped")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="RECOON",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router, prefix="/api", tags=["Health"])
app.include_router(auth.router, prefix="/api", tags=["Auth"])
app.include_router(scan.router, prefix="/api", tags=["Scan"])
app.include_router(vms.router, prefix="/api", tags=["VMs"])
app.include_router(settings_routes.router, prefix="/api", tags=["Settings"])
app.include_router(tools_routes.router, prefix="/api", tags=["Tools"])
app.include_router(notifications_routes.router, prefix="/api", tags=["Notifications"])
app.include_router(ws_router, prefix="/ws", tags=["WebSocket"])


@app.get("/")
async def root():
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
        "health": "/api/health"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        log_level="info"
    )
