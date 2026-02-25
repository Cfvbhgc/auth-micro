"""
AuthMicro — FastAPI authentication microservice.

Provides registration, login, JWT-based sessions, 2FA (TOTP), and
password reset functionality backed by PostgreSQL and Redis.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import init_db
from app.middleware.rate_limiter import close_redis
from app.routers import auth, password, totp

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle hooks."""
    logger.info("Starting AuthMicro — initializing database tables...")
    await init_db()
    logger.info("Database tables created.")
    yield
    logger.info("Shutting down — closing Redis connection...")
    await close_redis()
    logger.info("Shutdown complete.")


app = FastAPI(
    title="AuthMicro",
    description="Authentication microservice with JWT, 2FA, and password reset",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow all origins in development
# TODO: restrict origins in production
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers
app.include_router(auth.router)
app.include_router(totp.router)
app.include_router(password.router)


@app.get("/health", tags=["health"])
async def health_check() -> dict:
    """Simple health check endpoint for load balancers and monitoring."""
    return {"status": "healthy", "service": "AuthMicro"}
