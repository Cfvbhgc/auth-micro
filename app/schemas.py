"""
Pydantic schemas for request validation and response serialization.
"""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


# ── Auth ─────────────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginWith2FARequest(BaseModel):
    """Used when the user has 2FA enabled and must supply a TOTP code."""
    email: EmailStr
    password: str
    totp_code: str = Field(..., min_length=6, max_length=6)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class MessageResponse(BaseModel):
    message: str


# ── User ─────────────────────────────────────────────────────────────────

class UserResponse(BaseModel):
    id: UUID
    email: str
    username: str
    is_active: bool
    is_2fa_enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True


# ── 2FA / TOTP ──────────────────────────────────────────────────────────

class TOTPSetupResponse(BaseModel):
    """Returned when the user enables 2FA — contains the provisioning URI."""
    secret: str
    provisioning_uri: str


class TOTPVerifyRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=6)


# ── Password reset ──────────────────────────────────────────────────────

class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str = Field(..., min_length=8, max_length=128)
