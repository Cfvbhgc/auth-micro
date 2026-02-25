"""
Core authentication endpoints: register, login, refresh, logout, and me.

All public endpoints (register, login, refresh) are rate-limited.
Logout and profile require a valid access token.
"""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth_middleware import get_current_user_id
from app.middleware.rate_limiter import rate_limit_check
from app.models import RefreshToken, User
from app.schemas import (
    LoginRequest,
    LoginWith2FARequest,
    MessageResponse,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from app.services.jwt_handler import jwt_handler
from app.services.password import password_service
from app.services.totp_service import totp_service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_check)],
)
async def register(body: RegisterRequest, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """
    Register a new user account.

    Creates the user, hashes the password with bcrypt, and returns an
    access + refresh token pair so the client is immediately logged in.
    """
    # Check for duplicate email
    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    # Check for duplicate username
    existing_username = await db.execute(select(User).where(User.username == body.username))
    if existing_username.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already taken",
        )

    # Create user
    user = User(
        email=body.email,
        username=body.username,
        password_hash=password_service.hash_password(body.password),
    )
    db.add(user)
    await db.flush()  # populate user.id

    # Generate tokens
    access_token = jwt_handler.create_access_token(user.id)
    refresh_token_str, expires_at = jwt_handler.create_refresh_token(user.id)

    # Persist refresh token
    db.add(RefreshToken(user_id=user.id, token=refresh_token_str, expires_at=expires_at))

    return TokenResponse(access_token=access_token, refresh_token=refresh_token_str)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_check)],
)
async def login(body: LoginRequest, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """
    Authenticate with email and password.

    If the user has 2FA enabled, this endpoint returns a 403 indicating
    the client must re-submit with a TOTP code via /auth/login/2fa.
    """
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()

    if user is None or not password_service.verify_password(body.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    # If 2FA is enabled, reject and ask client to use the 2FA login endpoint
    if user.is_2fa_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="2FA is enabled — use /auth/login/2fa with a TOTP code",
        )

    return await _issue_tokens(user, db)


@router.post(
    "/login/2fa",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_check)],
)
async def login_with_2fa(body: LoginWith2FARequest, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """
    Authenticate with email, password, and TOTP code.

    Used when the user has 2FA enabled. The TOTP code must be valid
    for the current time window (+-30 seconds drift allowed).
    """
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()

    if user is None or not password_service.verify_password(body.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    if not user.is_2fa_enabled or not user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is not enabled for this account",
        )

    if not totp_service.verify_code(user.totp_secret, body.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code",
        )

    return await _issue_tokens(user, db)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_check)],
)
async def refresh(body: RefreshRequest, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """
    Exchange a valid refresh token for a new access + refresh token pair.

    The old refresh token is revoked (rotated) to limit the blast radius
    of a leaked token.
    """
    # Decode token
    try:
        payload = jwt_handler.decode_token(body.refresh_token)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    if payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
        )

    # Look up stored token
    result = await db.execute(
        select(RefreshToken).where(RefreshToken.token == body.refresh_token)
    )
    stored_token = result.scalar_one_or_none()

    if stored_token is None or stored_token.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token is revoked or not found",
        )

    # Revoke old token (rotation)
    stored_token.is_revoked = True

    user_id = UUID(payload["sub"])

    # Issue new pair
    access_token = jwt_handler.create_access_token(user_id)
    new_refresh_str, expires_at = jwt_handler.create_refresh_token(user_id)
    db.add(RefreshToken(user_id=user_id, token=new_refresh_str, expires_at=expires_at))

    return TokenResponse(access_token=access_token, refresh_token=new_refresh_str)


@router.post("/logout", response_model=MessageResponse)
async def logout(
    body: RefreshRequest,
    _user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """
    Revoke a refresh token, effectively logging the user out on that device.

    Requires a valid access token in the Authorization header.
    """
    result = await db.execute(
        select(RefreshToken).where(RefreshToken.token == body.refresh_token)
    )
    stored_token = result.scalar_one_or_none()

    if stored_token is not None:
        stored_token.is_revoked = True

    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=UserResponse)
async def get_me(
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> UserResponse:
    """Return the profile of the currently authenticated user."""
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return UserResponse.model_validate(user)


# ── Helpers ──────────────────────────────────────────────────────────────

async def _issue_tokens(user: User, db: AsyncSession) -> TokenResponse:
    """Create an access + refresh token pair and persist the refresh token."""
    access_token = jwt_handler.create_access_token(user.id)
    refresh_token_str, expires_at = jwt_handler.create_refresh_token(user.id)
    db.add(RefreshToken(user_id=user.id, token=refresh_token_str, expires_at=expires_at))
    return TokenResponse(access_token=access_token, refresh_token=refresh_token_str)
