from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .config import get_settings
from .database import Base, engine
from .middleware import NetworkLoggingMiddleware, SecurityHeadersMiddleware
from . import models_phase2  # noqa: F401 — registers AuthorizedTarget/ScanJob on Base.metadata
from . import models_proxy  # noqa: F401 — registers NetworkProxyConfig on Base.metadata
from .routers import auth, dashboard, keys, logs, phase2, proxy, proxy_configs, rotation

settings = get_settings()

app = FastAPI(title=settings.APP_NAME, version="1.0.0")

# NOTE: for production, prefer Alembic migrations (see backend/alembic/) over
# create_all. This call is a convenience for local/dev so `uvicorn app.main:app`
# works out of the box with no extra steps.
Base.metadata.create_all(bind=engine)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(NetworkLoggingMiddleware)

app.include_router(auth.router)
app.include_router(keys.router)
app.include_router(rotation.router)
app.include_router(logs.router)
app.include_router(dashboard.router)
app.include_router(proxy.router)
app.include_router(phase2.router)
app.include_router(proxy_configs.router)

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend" / "admin"
if FRONTEND_DIR.exists():
    app.mount("/admin", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="admin-frontend")

ORIGINAL_APP_DIR = Path(__file__).resolve().parents[2] / "original-app"
if ORIGINAL_APP_DIR.exists():
    app.mount("/app", StaticFiles(directory=str(ORIGINAL_APP_DIR), html=True), name="original-app")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": settings.APP_NAME}
