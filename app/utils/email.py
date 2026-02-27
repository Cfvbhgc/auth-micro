"""
Mock email sender for password reset flow.

In production this would integrate with an SMTP service or transactional
email provider (SendGrid, SES, etc.). For now it just logs the email
content to stdout.
"""

import logging

logger = logging.getLogger(__name__)

# TODO: add real SMTP / SendGrid integration


async def send_password_reset_email(to_email: str, reset_token: str) -> None:
    """
    "Send" a password reset email by logging it.

    In a real deployment you'd fire off an actual email here containing
    a link like: https://yourapp.com/reset-password?token=<reset_token>
    """
    reset_link = f"https://example.com/reset-password?token={reset_token}"

    logger.info(
        "===== PASSWORD RESET EMAIL =====\n"
        "To: %s\n"
        "Subject: Reset your password\n"
        "Body:\n"
        "Click the link below to reset your password:\n"
        "%s\n"
        "This link expires in 1 hour.\n"
        "================================",
        to_email,
        reset_link,
    )

    # TODO: add email verification flow — send a similar email on registration
