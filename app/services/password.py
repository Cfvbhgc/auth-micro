"""
Password hashing and verification using bcrypt.

bcrypt automatically handles salting, so we don't need to manage salts
ourselves.
"""

import bcrypt


class PasswordService:
    """Thin wrapper around bcrypt for hashing and verifying passwords."""

    @staticmethod
    def hash_password(plain_password: str) -> str:
        """
        Hash a plaintext password with bcrypt.

        Returns the hash as a UTF-8 string suitable for database storage.
        """
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
        return hashed.decode("utf-8")

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """
        Check a plaintext password against a stored bcrypt hash.

        Returns True if the password matches, False otherwise.
        """
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )


password_service = PasswordService()
