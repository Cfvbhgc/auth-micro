"""
TOTP (Time-based One-Time Password) service using pyotp.

Generates secrets, provisioning URIs for authenticator apps, and
verifies 6-digit codes.
"""

import pyotp


class TOTPService:
    """Manages TOTP secret generation, URI creation, and code verification."""

    ISSUER_NAME = "AuthMicro"

    @staticmethod
    def generate_secret() -> str:
        """Generate a new random TOTP secret (base32-encoded)."""
        return pyotp.random_base32()

    @staticmethod
    def get_provisioning_uri(secret: str, email: str) -> str:
        """
        Build the otpauth:// URI that authenticator apps scan as a QR code.

        The URI encodes the secret, issuer name, and user identifier so
        apps like Google Authenticator can set up the account automatically.
        """
        totp = pyotp.TOTP(secret)
        return totp.provisioning_uri(name=email, issuer_name=TOTPService.ISSUER_NAME)

    @staticmethod
    def verify_code(secret: str, code: str) -> bool:
        """
        Verify a 6-digit TOTP code against the secret.

        Uses a +-1 window (valid_window=1) to account for slight clock
        drift between server and client device.
        """
        totp = pyotp.TOTP(secret)
        return totp.verify(code, valid_window=1)


totp_service = TOTPService()
