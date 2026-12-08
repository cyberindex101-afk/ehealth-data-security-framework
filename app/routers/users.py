"""
User management routes (admin-facing).

RBAC (Option A): User management is ADMIN-ONLY. Listing accounts exposes cross-role data
(usernames, roles, active flags), which only the oversight/administrator role may see. Every
other role (patient, nurse, doctor) is rejected with 403 by require_roles("admin") below.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
import pyotp

from app.database import get_db
from app.models import User
from app.schemas import StaffCreateRequest
from app.security import require_roles, hash_password, generate_otp_secret
from app.audit import log_event


STAFF_ROLES = ("doctor", "nurse")


router = APIRouter(prefix="/api/users", tags=["Users"])


@router.get("/")
def list_users(
    db: Session = Depends(get_db),
    acting_user: User = Depends(require_roles("admin")),
):
    """
    List users for administrative oversight.

    Access is restricted to admins because this endpoint exposes cross-role account data.
    """
    rows = db.query(User).order_by(User.id.asc()).all()
    log_event(db, action="list_users", resource_type="user", user=acting_user)
    return [
        {
            "id": x.id,
            "username": x.username,
            "full_name": x.full_name,
            "role": x.role,
            "is_active": x.is_active,
            "created_at": x.created_at,
        }
        for x in rows
    ]


@router.post("/", status_code=201)
def create_staff_user(
    payload: StaffCreateRequest,
    db: Session = Depends(get_db),
    acting_user: User = Depends(require_roles("admin")),
):
    role = payload.role.strip().lower()
    if role not in STAFF_ROLES:
        raise HTTPException(status_code=400, detail=f"Role must be one of: {STAFF_ROLES}")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=409, detail="Username already exists")

    otp_secret = generate_otp_secret()
    user = User(
        username=payload.username,
        full_name=payload.full_name,
        role=role,
        password_hash=hash_password(payload.password),
        otp_secret=otp_secret,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    log_event(
        db,
        action="create_staff_user",
        resource_type="user",
        resource_id=str(user.id),
        details=f"role={role}",
        user=acting_user,
    )

    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role,
        "otp_secret": otp_secret,
        "otp_provisioning_uri": pyotp.TOTP(otp_secret).provisioning_uri(name=user.username, issuer_name="EHealthFramework"),
    }
