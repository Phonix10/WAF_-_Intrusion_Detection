import logging
import time
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.model_loader import ModelLoader
from app.routes.predict import router as predict_router

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("ids.main")

# ---------------------------------------------------------------------------
# Shared model registry (populated at startup, shared across requests)
# ---------------------------------------------------------------------------
model_registry: dict = {}


# ---------------------------------------------------------------------------
# Application lifespan — load models once at startup, clean up at shutdown
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan context manager for resource management."""
    logger.info("🚀  IDS Backend starting up — loading ML models...")
    try:
        loader = ModelLoader()
        loaded = loader.load_all()
        model_registry.update(loaded)
        logger.info("✅  All ML models loaded successfully.")
    except Exception as exc:
        logger.critical("❌  Model loading failed: %s", exc, exc_info=True)
        raise RuntimeError(f"Startup aborted — model loading failed: {exc}") from exc

    # Store registry on app.state so routes can access it via request.app.state
    app.state.models = model_registry

    yield  # Application is running

    logger.info("🛑  IDS Backend shutting down — releasing resources.")
    model_registry.clear()


# ---------------------------------------------------------------------------
# FastAPI application instance
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Intrusion Detection System API",
    description=(
        "Production-ready IDS backend powered by machine learning. "
        "Detects network intrusions, classifies attack types, and flags unknown anomalies."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Tighten in production (list specific origins)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def request_timing_middleware(request: Request, call_next):
    """Log every request with duration for observability."""
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = (time.perf_counter() - start) * 1000
    logger.info(
        "%-6s %s → %d  (%.1f ms)",
        request.method,
        request.url.path,
        response.status_code,
        duration_ms,
    )
    response.headers["X-Process-Time-Ms"] = f"{duration_ms:.2f}"
    return response


# ---------------------------------------------------------------------------
# Global exception handler — never expose raw stack traces to clients
# ---------------------------------------------------------------------------
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled exception on %s: %s", request.url.path, exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred. Please try again later."},
    )


# ---------------------------------------------------------------------------
# Health check endpoint
# ---------------------------------------------------------------------------
@app.get(
    "/health",
    tags=["Health"],
    summary="Health check",
    response_description="Service health status and loaded model inventory",
)
async def health_check(request: Request):
    """
    Returns the health status of the service and confirms which models are loaded.

    Use this endpoint for liveness/readiness probes in Kubernetes or similar orchestrators.
    """
    loaded_models = list(request.app.state.models.keys()) if hasattr(request.app.state, "models") else []
    return {
        "status": "healthy",
        "service": "Intrusion Detection System API",
        "version": app.version,
        "models_loaded": loaded_models,
        "model_count": len(loaded_models),
    }


# ---------------------------------------------------------------------------
# Include routers
# ---------------------------------------------------------------------------
app.include_router(predict_router, prefix="", tags=["Prediction"])


# ---------------------------------------------------------------------------
# Development server entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,          # Hot-reload in development; disable in production
        log_level="info",
        access_log=False,     # We handle access logging ourselves via middleware
    )
