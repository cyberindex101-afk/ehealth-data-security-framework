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


class Settings(BaseModel):
    """
    Strongly-typed settings object.

    Pydantic helps ensure settings have expected data types and provides a clean
    interface (`settings.database_url`, etc.) throughout the codebase.
    """

    app_name: str = "E-Health Data Security Framework"

    # The JWT secret signs access tokens and temporary MFA tokens.
    # In production this must be rotated and sourced from a secret manager.
    jwt_secret: str = os.getenv("EHEALTH_JWT_SECRET", "dev-only-change-me-immediately")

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
