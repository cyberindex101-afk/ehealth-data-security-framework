"""
User management routes (admin-facing).

RBAC (Option A): User management is ADMIN-ONLY. Listing accounts exposes cross-role data
(usernames, roles, active flags), which only the oversight/administrator role may see. Every
other role (patient, nurse, doctor) is rejected with 403 by require_roles("admin") below.
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.security import require_roles
from app.audit import log_event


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
