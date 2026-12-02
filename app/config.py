"""
Centralized configuration module.

Why this file exists:
- We keep all configuration in one place so that route files and service files do not
  need to know where values come from.
- This module is intentionally verbose and explicit to help readers understand each
  setting and how it maps to the security architecture layers.
"""

from pydantic import BaseModel
import os
import secrets
import warnings


def _jwt_secret() -> str:
    """
    Read the JWT signing secret from the environment.

    There is deliberately NO fixed fallback value: a default committed to a public
    repository would let anyone forge tokens. If the variable is missing we generate a
    random per-process secret (so the app still starts for local development) and warn.
    Consequence: tokens stop working after every restart until EHEALTH_JWT_SECRET is set.
    """
    value = os.getenv("EHEALTH_JWT_SECRET")
    if value:
        return value
    warnings.warn(
        "EHEALTH_JWT_SECRET is not set; using a random temporary secret. "
        "Set it in production so sessions survive restarts.",
        RuntimeWarning,
    )
    return secrets.token_urlsafe(48)


class Settings(BaseModel):
    """
    Strongly-typed settings object.

    Pydantic helps ensure settings have expected data types and provides a clean
    interface (`settings.database_url`, etc.) throughout the codebase.
    """

    app_name: str = "E-Health Data Security Framework"

    # The JWT secret signs access tokens and temporary MFA tokens.
    # In production this must be rotated and sourced from a secret manager.
    jwt_secret: str = _jwt_secret()

    # JWT algorithm used for signing and verification.
    jwt_algorithm: str = "HS256"

    # Token lifetimes are split by function: pre-MFA vs post-MFA.
    jwt_access_minutes: int = int(os.getenv("EHEALTH_JWT_ACCESS_MINUTES", "60"))
    jwt_mfa_minutes: int = int(os.getenv("EHEALTH_JWT_MFA_MINUTES", "10"))

    # Database URL for the PostgreSQL cloud storage layer.
    # Expected from /home/ubuntu/.config/ehealth.env via EHEALTH_DATABASE_URL.
    database_url: str = os.getenv("EHEALTH_DATABASE_URL", "sqlite:///./ehealth_dev.db")

    # Role constants are centralized to avoid typo-based authorization bugs.
    roles: tuple[str, ...] = ("admin", "doctor", "nurse", "patient")


settings = Settings()
