"""
Centralized audit logging utility.

Centralization is important because if each route writes logs ad-hoc, format consistency
breaks and compliance analysis becomes difficult.
"""

from sqlalchemy.orm import Session
from app.models import AuditLog, User


def log_event(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: str | None = None,
    user: User | None = None,
) -> None:
    """
    Persist one audit event.

    Parameters are explicit to keep log entries structured and queryable.
    """
    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else None,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
    )
    db.add(entry)
    db.commit()
