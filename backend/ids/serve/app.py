import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend import auth, container
from backend.chatbot import api as chatbot
from backend.core.logs import get_system_logger
from backend.ids.alerts.sources import current_mode
from backend.ids.serve.audit import audit_requests
from backend.ids.serve.routers import actions, alerts, analytics, detection, evaluation, mock_mode, system
from backend.pentest import api as pentest

_ROUTERS = (auth, system, alerts, actions, detection, evaluation, analytics, mock_mode, pentest, chatbot)
_LOCAL_ORIGINS = ("http://localhost", "http://localhost:80", "http://localhost:5173", "http://localhost:5174")


def _allowed_origins() -> list[str]:
    configured = (origin.strip() for origin in os.getenv("CORS_ALLOWED_ORIGINS", "").split(","))
    return sorted({*_LOCAL_ORIGINS, *filter(None, configured)})


@asynccontextmanager
async def _lifespan(app: FastAPI):
    auth.check_configuration()
    container.mitigation_repository()
    container.detection_service().load()
    get_system_logger().info("Aegis is ready (mode: %s)", current_mode())
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="Aegis IDS Mock Service", version="0.2.0", lifespan=_lifespan)
    for module in _ROUTERS:
        app.include_router(module.router)

    # CORS is added after authentication so that it wraps it and 401 responses stay readable.
    origins = _allowed_origins()
    app.add_middleware(auth.AuthMiddleware, allowed_origins=origins)
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"]
    )
    app.middleware("http")(audit_requests)
    return app


app = create_app()
