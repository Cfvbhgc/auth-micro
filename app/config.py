"""
Application configuration loaded from environment variables.

Uses pydantic-settings to parse and validate all config values at startup.
"""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Central configuration for the AuthMicro service."""

    DATABASE_URL: str = "postgresql://auth:auth123@db:5432/authdb"
    REDIS_URL: str = "redis://redis:6379/0"

    JWT_SECRET: str = "super-secret-jwt-key"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Rate limiting
    RATE_LIMIT_REQUESTS: int = 5
    RATE_LIMIT_WINDOW_SECONDS: int = 60

    # TODO: add email verification flow config (SMTP settings, etc.)

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()
