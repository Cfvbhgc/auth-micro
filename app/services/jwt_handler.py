"""
JWT token creation and verification.

Access tokens are short-lived (15 min default). Refresh tokens are long-lived
(7 days default) and stored in the database so they can be revoked.
"""

from datetime import datetime, timedelta
from typing import Optional
from uuid import UUID

import jwt

from app.config import settings


class JWTHandler:
    """Handles encoding and decoding of JWT access and refresh tokens."""

    def __init__(self) -> None:
        self.secret = settings.JWT_SECRET
        self.algorithm = settings.JWT_ALGORITHM
        self.access_expire_minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES
        self.refresh_expire_days = settings.REFRESH_TOKEN_EXPIRE_DAYS

    def create_access_token(self, user_id: UUID, extra_claims: Optional[dict] = None) -> str:
        """
        Create a short-lived access token.

        The 'sub' claim carries the user id as a string so downstream
        middleware can identify the caller.
        """
        now = datetime.utcnow()
        payload = {
            "sub": str(user_id),
            "type": "access",
            "iat": now,
            "exp": now + timedelta(minutes=self.access_expire_minutes),
        }
        if extra_claims:
            payload.update(extra_claims)
        return jwt.encode(payload, self.secret, algorithm=self.algorithm)

    def create_refresh_token(self, user_id: UUID) -> tuple[str, datetime]:
        """
        Create a long-lived refresh token.

        Returns both the encoded token string and its expiration datetime
        so the caller can persist it in the database.
        """
        now = datetime.utcnow()
        expires_at = now + timedelta(days=self.refresh_expire_days)
        payload = {
            "sub": str(user_id),
            "type": "refresh",
            "iat": now,
            "exp": expires_at,
        }
        token = jwt.encode(payload, self.secret, algorithm=self.algorithm)
        return token, expires_at

    def decode_token(self, token: str) -> dict:
        """
        Decode and validate a JWT token.

        Raises jwt.ExpiredSignatureError if the token is expired,
        jwt.InvalidTokenError for any other validation failure.
        """
        return jwt.decode(token, self.secret, algorithms=[self.algorithm])

    def create_password_reset_token(self, user_id: UUID) -> str:
        """Create a single-use token for password resets (valid 1 hour)."""
        now = datetime.utcnow()
        payload = {
            "sub": str(user_id),
            "type": "password_reset",
            "iat": now,
            "exp": now + timedelta(hours=1),
        }
        return jwt.encode(payload, self.secret, algorithm=self.algorithm)


jwt_handler = JWTHandler()
