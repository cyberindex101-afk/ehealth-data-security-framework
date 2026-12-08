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
import hmac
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
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token") from exc


def generate_otp_secret() -> str:
    """Generate a random TOTP seed for MFA enrollment."""
    return pyotp.random_base32()


def verify_otp_code(secret: str, code: str, last_used_step: Optional[int] = None) -> Optional[int]:
    """
    Verify a TOTP code.

    valid_window=1 allows minor clock drift (+/- one 30-second step).
    """
    totp = pyotp.TOTP(secret)
    now = datetime.now(timezone.utc)
    current_step = totp.timecode(now)
    for offset in (-1, 0, 1):
        step = current_step + offset
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), str(code).strip()):
            return step
    return None


def is_locked(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > datetime.utcnow()


def record_auth_failure(db: Session, user: User) -> None:
    user.failed_login_count = (user.failed_login_count or 0) + 1
    if user.failed_login_count >= settings.login_max_failures:
        user.locked_until = datetime.utcnow() + timedelta(minutes=settings.login_lockout_minutes)
        user.failed_login_count = 0
    db.commit()


def clear_auth_failures(db: Session, user: User) -> None:
    if user.failed_login_count or user.locked_until:
        user.failed_login_count = 0
        user.locked_until = None
        db.commit()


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
