"""
Authentication and authorization primitives.

This module implements:
- Password hashing and verification
- JWT generation and verification
- OTP generation and verification via TOTP (pyotp)
- Role-check dependency helpers for RBAC
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
import jwt
import pyotp
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# OAuth2PasswordBearer only extracts Bearer token from Authorization header.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def hash_password(password: str) -> str:
    """Hash a plaintext password for secure storage."""
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify user-entered plaintext password against stored hash."""
    return pwd_context.verify(password, password_hash)


def create_token(subject: str, role: str, minutes: int, mfa_verified: bool, token_kind: str = "access") -> str:
    """
    Create a signed JWT token.

    Token claims included:
    - sub: user identity (username)
    - role: RBAC role
    - mfa_verified: whether OTP stage is complete
    - kind: "mfa_temp" or "access"
    - exp: expiry timestamp in UTC
    """
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "mfa_verified": mfa_verified,
        "kind": token_kind,
        "exp": now + timedelta(minutes=minutes),
        "iat": now,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> dict:
    """Decode and validate JWT, raising HTTP 401 if invalid/expired."""
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid token: {exc}") from exc


def generate_otp_secret() -> str:
    """Generate a random TOTP seed for MFA enrollment."""
    return pyotp.random_base32()


def verify_otp_code(secret: str, code: str) -> bool:
    """
    Verify a TOTP code.

    valid_window=1 allows minor clock drift (+/- one 30-second step).
    """
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    """
    Resolve the authenticated user from bearer token.

    This dependency is the gate between anonymous calls and authenticated operations.
    """
    payload = decode_token(token)
    username: Optional[str] = payload.get("sub")
    if not username:
        raise HTTPException(status_code=401, detail="Missing subject in token")

    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    if not payload.get("mfa_verified", False):
        raise HTTPException(status_code=401, detail="MFA verification required")

    return user


def require_roles(*allowed_roles: str):
    """
    Factory that returns a dependency enforcing role-based access control.

    Example:
        @router.get("/admin")
        def admin_only(user=Depends(require_roles("admin"))):
            ...
    """

    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail=f"Role '{user.role}' is not allowed for this action")
        return user

    return dependency
