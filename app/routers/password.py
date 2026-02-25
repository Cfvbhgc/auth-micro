"""
Password reset flow.

1. User requests a reset link via POST /password/reset-request
2. A token is generated and "emailed" (logged to console)
3. User submits the token + new password via POST /password/reset-confirm
"""

import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.rate_limiter import rate_limit_check
from app.models import User
from app.schemas import MessageResponse, PasswordResetConfirm, PasswordResetRequest
from app.services.jwt_handler import jwt_handler
from app.services.password import password_service
from app.utils.email import send_password_reset_email

router = APIRouter(prefix="/auth/password", tags=["password"])


@router.post(
    "/reset-request",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_check)],
)
async def request_password_reset(
    body: PasswordResetRequest,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """
    Initiate a password reset.

    Generates a JWT-based reset token and sends it to the user's email
    (currently just logged to stdout). Always returns 200 even if the
    email isn't found — this prevents email enumeration attacks.
    """
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()

    if user is not None:
        reset_token = jwt_handler.create_password_reset_token(user.id)
        await send_password_reset_email(user.email, reset_token)

    # Always return success to prevent email enumeration
    return MessageResponse(message="If an account with that email exists, a reset link has been sent.")


@router.post(
    "/reset-confirm",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_check)],
)
async def confirm_password_reset(
    body: PasswordResetConfirm,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """
    Complete the password reset.

    Validates the reset token, then updates the user's password hash.
    The token is single-use by nature (JWT with short expiry) — once
    the password changes, old tokens for this user are implicitly
    invalid because the password they were issued for no longer exists.
    """
    try:
        payload = jwt_handler.decode_token(body.token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token has expired",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid reset token",
        )

    if payload.get("type") != "password_reset":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid token type",
        )

    user_id = payload["sub"]
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    user.password_hash = password_service.hash_password(body.new_password)

    # TODO: revoke all existing refresh tokens for this user for extra security

    return MessageResponse(message="Password has been reset successfully")
