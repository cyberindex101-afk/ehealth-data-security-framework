

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, AuditLog
from app.security import require_roles
from app.audit import log_event


router = APIRouter(prefix="/api/audit", tags=["Audit"])


@router.get("/")
def list_audit_logs(
    db: Session = Depends(get_db),
    acting_user: User = Depends(require_roles("admin")),
):
    """
    Return latest audit logs.

    Only admins can view global logs because logs include cross-user activity traces.
    """
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(500).all()
    log_event(db, action="view_audit_log", resource_type="audit_log", user=acting_user)

    return [
        {
            "id": r.id,
            "user_id": r.user_id,
            "username": r.username,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details,
            "timestamp": r.timestamp,
        }
        for r in rows
    ]
