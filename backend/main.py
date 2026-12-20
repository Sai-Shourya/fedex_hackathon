"""FastAPI entrypoint for SHAASTRA 2027 FedEx Hackathon — Self-Healing Platform (Round 1)."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.routes import diagnosis_routes, incident_routes, investigation_routes
from backend.db.database import init_db
from backend.utils.logger import get_logger, get_settings

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize PostgreSQL connection & schema idempotently on startup."""
    connected = init_db()
    logger.info(
        "Backend startup complete",
        extra={"extra_fields": {"postgresql_connected": connected, "read_only_mode": True}},
    )
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Self-Healing Platform — Round 1 Incident Intelligence API",
        description=(
            "Read-only AI-powered Incident Detection, Investigation, and Root Cause Diagnosis "
            "platform for the SHAASTRA 2027 FedEx Hackathon."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(incident_routes.router)
    app.include_router(investigation_routes.router)
    app.include_router(diagnosis_routes.router)

    @app.get("/")
    def root() -> dict[str, object]:
        return {
            "service": "Self-Healing Platform (Round 1)",
            "mode": "read_only_diagnosis",
            "docs": "/docs",
            "health": "/api/health",
        }

    return app


app = create_app()
