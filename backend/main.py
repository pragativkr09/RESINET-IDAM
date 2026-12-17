"""
RESINET-IDAM: FastAPI Application Entrypoint
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse

from backend.core.config import settings
from backend.core.logging_config import get_logger
from backend.db.connection import db
from backend.db.seed import initialize_database
from backend.routers import auth, detection, iam, monitoring, system, zero_trust

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    health = db.check_health()
    if health.get("connected"):
        try:
            initialize_database()
            logger.info("RESINET-IDAM startup: MySQL verified and initialized.")
        except Exception as exc:
            logger.error("Database initialization error on startup: %s", exc)
    else:
        logger.warning("MySQL not reachable at startup (%s). API running in degraded DB mode.", health.get("error"))
    yield


app = FastAPI(
    title="RESINET-IDAM API",
    description="Adaptive Deep Learning and Zero-Trust Framework for Detecting Zero-Day Intrusions in IT-OT Hybrid Critical Infrastructures.",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1024)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Check server logs for diagnostics."},
    )


app.include_router(system.router)
app.include_router(auth.router)
app.include_router(iam.router)
app.include_router(zero_trust.router)
app.include_router(detection.router)
app.include_router(monitoring.router)


@app.get("/")
def root():
    return {
        "service": settings.APP_NAME,
        "version": "2.0.0",
        "docs": "/docs",
        "redoc": "/redoc",
        "health": "/health",
        "system_health": "/api/system/health",
    }


@app.get("/health", tags=["System & About"])
def health():
    return system.health_check()
