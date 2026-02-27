"""
2FA (TOTP) management endpoints.

Users can enable 2FA, verify their setup with an initial code, and
disable 2FA. All endpoints require authentication.
"""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth_middleware import get_current_user_id
from app.models import User
from app.schemas import MessageResponse, TOTPSetupResponse, TOTPVerifyRequest
from app.services.totp_service import totp_service

router = APIRouter(prefix="/auth/2fa", tags=["2fa"])


@router.post("/setup", response_model=TOTPSetupResponse)
async def setup_2fa(
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> TOTPSetupResponse:
    """
    Generate a new TOTP secret for the authenticated user.

    Returns the raw secret and a provisioning URI. The client should
    render the URI as a QR code for the user to scan with their
    authenticator app.

    This does NOT enable 2FA yet — the user must verify a code first
    via POST /auth/2fa/verify.
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if user.is_2fa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is already enabled",
        )

    secret = totp_service.generate_secret()
    user.totp_secret = secret
    # Don't enable yet — wait for verify step

    provisioning_uri = totp_service.get_provisioning_uri(secret, user.email)

    return TOTPSetupResponse(secret=secret, provisioning_uri=provisioning_uri)


@router.post("/verify", response_model=MessageResponse)
async def verify_and_enable_2fa(
    body: TOTPVerifyRequest,
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """
    Verify a TOTP code and finalize 2FA setup.

    The user must call /setup first to get a secret, add it to their
    authenticator app, and then call this endpoint with a valid code.
    On success, 2FA is permanently enabled until explicitly disabled.
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if user.is_2fa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is already enabled",
        )

    if not user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Call /auth/2fa/setup first to generate a secret",
        )

    if not totp_service.verify_code(user.totp_secret, body.totp_code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid TOTP code — make sure your authenticator app is synced",
        )

    user.is_2fa_enabled = True
    return MessageResponse(message="2FA enabled successfully")


@router.post("/disable", response_model=MessageResponse)
async def disable_2fa(
    body: TOTPVerifyRequest,
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """
    Disable 2FA for the authenticated user.

    Requires a valid TOTP code as confirmation to prevent accidental
    or unauthorized disabling.
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if not user.is_2fa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is not enabled",
        )

    if not totp_service.verify_code(user.totp_secret, body.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code",
        )

    user.is_2fa_enabled = False
    user.totp_secret = None
    return MessageResponse(message="2FA disabled successfully")
