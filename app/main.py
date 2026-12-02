"""
FastAPI application entry point.

This module wires together:
- API routers (auth/users/patients/vitals/audit)
- template routes for the multi-page frontend
- static assets
- lightweight startup compatibility migration
"""

import json
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request, Depends
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, engine, get_db
from app.models import User, Patient, EncryptedVital, AuditLog, EHRRecord, EncryptionKey
from app.security import get_current_user, require_roles
from app.routers import auth as auth_router
from app.routers import users as users_router
from app.routers import patients as patients_router
from app.routers import vitals as vitals_router
from app.routers import audit as audit_router
from app.routers import admin as admin_router
from app.services.analytics import run_encrypted_bp_analytics
from app.he_engine import he_engine


# Create schema metadata for local reproducibility.
Base.metadata.create_all(bind=engine)

# Backward-compatible schema evolution for existing DB deployments.
# These run on every startup and are IDEMPOTENT ("IF NOT EXISTS" / guarded UPDATE), so they are
# safe to re-run and will not fail on an already-migrated database.
with engine.begin() as conn:
    # Ownership column (added in a previous iteration).
    conn.execute(text("ALTER TABLE patients ADD COLUMN IF NOT EXISTS created_by_user_id INTEGER"))
    # NEW: human-readable patient name column. Nullable so the ALTER cannot fail on existing rows.
    conn.execute(text("ALTER TABLE patients ADD COLUMN IF NOT EXISTS full_name VARCHAR(160)"))
    # BACKFILL: for legacy patients that have no name yet but ARE linked to a login account, copy
    # the name from that user. This gives existing records a sensible display name for free.
    conn.execute(
        text(
            """
            UPDATE patients AS p
            SET full_name = u.full_name
            FROM users AS u
            WHERE p.linked_user_id = u.id
              AND (p.full_name IS NULL OR p.full_name = '')
            """
        )
    )

app = FastAPI(title=settings.app_name)

# Resolve project root for template/static mounting.
ROOT_DIR = Path(__file__).resolve().parent.parent
app.mount("/static", StaticFiles(directory=str(ROOT_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(ROOT_DIR / "templates"))

# Register API routers.
app.include_router(auth_router.router)
app.include_router(users_router.router)
app.include_router(patients_router.router)
app.include_router(vitals_router.router)
app.include_router(audit_router.router)
# Admin oversight routes (READ-ONLY clinical oversight + assignment roster). Registered last; it
# is admin-gated internally and adds no clinical-write path.
app.include_router(admin_router.router)


# -----------------------------------------------------------------------------
# Multi-page frontend routes
# -----------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def register_page(request: Request):
    """Serve registration page (root path)."""
    return templates.TemplateResponse("register.html", {"request": request, "app_name": settings.app_name})


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    """Serve username/password login page."""
    return templates.TemplateResponse("login.html", {"request": request, "app_name": settings.app_name})


@app.get("/verify-otp", response_class=HTMLResponse)
def otp_page(request: Request):
    """Serve OTP verification page."""
    return templates.TemplateResponse("otp.html", {"request": request, "app_name": settings.app_name})


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request):
    """Serve role-based dashboard page."""
    return templates.TemplateResponse("dashboard.html", {"request": request, "app_name": settings.app_name})


# -----------------------------------------------------------------------------
# Existing API endpoints
# -----------------------------------------------------------------------------

@app.get("/api/health")
def health_check():
    """Simple service liveness endpoint for operational checks."""
    return {"status": "ok", "service": settings.app_name}


@app.get("/api/dashboard")
def dashboard_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Role-based dashboard summary endpoint used by dashboard cards."""
    if user.role == "admin":
        summary = {
            "total_users": db.query(User).count(),
            "total_patients": db.query(Patient).count(),
            "total_encrypted_vitals": db.query(EncryptedVital).count(),
            "total_audit_logs": db.query(AuditLog).count(),
        }
    elif user.role in ("doctor", "nurse"):
        if user.role == "doctor":
            assigned = db.query(Patient).filter(Patient.assigned_doctor_id == user.id).count()
        else:
            assigned = db.query(Patient).filter(Patient.assigned_nurse_id == user.id).count()

        summary = {
            "assigned_patients": assigned,
            "recent_vital_uploads": db.query(EncryptedVital).filter(EncryptedVital.uploaded_by_user_id == user.id).count(),
        }
    else:
        patient = db.query(Patient).filter(Patient.linked_user_id == user.id).first()
        summary = {
            "linked_patient_id": patient.id if patient else None,
            "records_visible": db.query(EncryptedVital).filter(EncryptedVital.patient_id == patient.id).count() if patient else 0,
        }

    return {"role": user.role, "username": user.username, "summary": summary}


@app.post("/api/demo/full-flow")
def demo_full_flow(
    acting_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """
    Demonstration endpoint for the complete secure workflow.

    Workflow covered:
    1) Create a demo patient record
    2) Create a demo EHR record
    3) Upload demo vitals through encrypted analytics path
    4) Return compact response bundle for UI demos
    """
    systolic_series = [120, 122, 125, 140, 135, 118]
    unique_suffix = datetime.utcnow().strftime("%Y%m%d%H%M%S%f")
    demo_mrn = f"DEMO-{unique_suffix}"

    demo_patient = Patient(
        medical_record_number=demo_mrn,
        date_of_birth="1990-01-01",
        sex="Other",
        created_by_user_id=acting_user.id,
    )
    db.add(demo_patient)
    db.commit()
    db.refresh(demo_patient)

    demo_ehr = EHRRecord(
        patient_id=demo_patient.id,
        created_by_user_id=acting_user.id,
        diagnosis="Demo Stage-1 Hypertension Observation",
        treatment_plan="Lifestyle intervention and periodic monitoring",
        notes="System-generated demo EHR for full workflow demonstration",
    )
    db.add(demo_ehr)
    db.commit()
    db.refresh(demo_ehr)

    analytics = run_encrypted_bp_analytics(systolic_series)

    existing_key = db.query(EncryptionKey).filter(EncryptionKey.key_label == "default_bp_key").first()
    if not existing_key:
        key_row = EncryptionKey(
            key_label="default_bp_key",
            scheme=he_engine.mode,
            public_key_json=json.dumps(he_engine.public_key_descriptor()),
            private_key_json=json.dumps(he_engine.private_key_descriptor()),
            created_by_user_id=acting_user.id,
        )
        db.add(key_row)
        db.commit()

    demo_vital = EncryptedVital(
        patient_id=demo_patient.id,
        uploaded_by_user_id=acting_user.id,
        he_scheme=he_engine.mode,
        encrypted_payload_json=json.dumps(analytics["encrypted_payload"]),
        analytics_snapshot_json=json.dumps(
            {
                "encrypted_result": analytics["encrypted_result"],
                "decrypted_result": analytics["decrypted_result"],
                "demo_generated": True,
            }
        ),
        noise_score=float(analytics["encrypted_payload"].get("noise_score", 0.0)),
        bootstrapped=bool(analytics["encrypted_payload"].get("bootstrapped", False)),
    )
    db.add(demo_vital)
    db.commit()
    db.refresh(demo_vital)

    return {
        "message": "Demo workflow completed",
        "patient": {
            "id": demo_patient.id,
            "medical_record_number": demo_patient.medical_record_number,
            "created_by_user_id": demo_patient.created_by_user_id,
        },
        "ehr_record": {
            "id": demo_ehr.id,
            "patient_id": demo_ehr.patient_id,
            "created_by_user_id": demo_ehr.created_by_user_id,
        },
        "vital": {
            "id": demo_vital.id,
            "patient_id": demo_vital.patient_id,
            "uploaded_by_user_id": demo_vital.uploaded_by_user_id,
        },
        "analytics": {
            "encrypted_result": analytics["encrypted_result"],
            "decrypted_result": analytics["decrypted_result"],
        },
    }
