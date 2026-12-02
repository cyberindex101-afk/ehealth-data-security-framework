"""
Dependency convenience wrappers.

This file keeps route modules concise by exposing reusable dependency aliases.
"""

from fastapi import Depends
from app.security import require_roles, get_current_user


current_user = Depends(get_current_user)
admin_user = Depends(require_roles("admin"))
clinical_user = Depends(require_roles("admin", "doctor", "nurse"))
all_roles_user = Depends(require_roles("admin", "doctor", "nurse", "patient"))
