"""
Encrypted vitals ingestion and analytics routes.

These endpoints map to the homomorphic-encryption + secure-processing layers of the framework,
AND enforce the Option A role mapping on top of them:

    | Action                   | Patient       | Nurse          | Doctor | Admin |
    |--------------------------|---------------|----------------|--------|-------|
    | UPLOAD + ENCRYPT vitals  | NO            | YES (assigned) | YES    | NO    |
    | VIEW vitals (by id)      | YES (own, RO) | YES (assigned) | YES    | NO    |

Why:
- Uploading vitals is clinical data entry, so it is Doctor/Nurse only. A patient never uploads
  (they only read their own results via /api/patients/me/vitals). Admin never enters clinical data.
- Admin is also blocked from reading individual clinical vitals (oversight role, not a care provider).
"""

import json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Patient, EncryptedVital, EncryptionKey
from app.schemas import VitalUploadRequest
from app.security import get_current_user, require_roles
from app.audit import log_event
from app.services.analytics import run_encrypted_bp_analytics
from app.he_engine import he_engine


router = APIRouter(prefix="/api/vitals", tags=["Encrypted Vitals"])


def _assert_patient_access(acting_user: User, patient: Patient) -> None:
    """
    Enforce strict Option A patient-scoped access for vitals.

    Rules (deliberately "assigned-only" — the previous "created-by chain" widening was removed
    to match the strict mapping):
    - Patient: only their own linked record.
    - Doctor: only patients where assigned_doctor_id == self.
    - Nurse: only patients where assigned_nurse_id == self.
    - Everyone else (incl. admin): rejected. Admin is also blocked at the endpoint level, but we
      fail closed here too in case this helper is ever reused.
    """
    if acting_user.role == "patient" and patient.linked_user_id == acting_user.id:
        return
    if acting_user.role == "doctor" and patient.assigned_doctor_id == acting_user.id:
        return
    if acting_user.role == "nurse" and patient.assigned_nurse_id == acting_user.id:
        return

    raise HTTPException(status_code=403, detail="You are not authorized to access this patient's vitals")


@router.post("/upload")
def upload_vitals_and_analyze(
    payload: VitalUploadRequest,
    db: Session = Depends(get_db),
    # RBAC GATE: ONLY doctor/nurse may upload+encrypt vitals (Option A). Admin removed; patient
    # never had access. Patient/admin receive 403.
    acting_user: User = Depends(require_roles("doctor", "nurse")),
):
    """
    Upload a blood-pressure time series, encrypt it, run secure analytics, and persist output.
    """
    patient = db.query(Patient).filter(Patient.id == payload.patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    # Even a doctor/nurse may only upload for a patient assigned to them.
    _assert_patient_access(acting_user, patient)

    if not payload.systolic_series:
        raise HTTPException(status_code=400, detail="Systolic series cannot be empty")

    analytics = run_encrypted_bp_analytics(payload.systolic_series)

    # Persist key descriptor if this is the first use in DB for demonstration purposes.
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

    row = EncryptedVital(
        patient_id=payload.patient_id,
        uploaded_by_user_id=acting_user.id,
        he_scheme=he_engine.mode,
        encrypted_payload_json=json.dumps(analytics["encrypted_payload"]),
        analytics_snapshot_json=json.dumps(
            {
                "encrypted_result": analytics["encrypted_result"],
                "decrypted_result": analytics["decrypted_result"],
                "diastolic_series_note": payload.diastolic_series,
            }
        ),
        noise_score=float(analytics["encrypted_payload"].get("noise_score", 0.0)),
        bootstrapped=bool(analytics["encrypted_payload"].get("bootstrapped", False)),
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    log_event(
        db,
        action="upload_encrypted_vitals",
        resource_type="encrypted_vitals",
        resource_id=str(row.id),
        details=f"patient_id={payload.patient_id}",
        user=acting_user,
    )

    return {
        "message": "Encrypted vitals stored and analytics completed",
        "vital_id": row.id,
        "encrypted_result": analytics["encrypted_result"],
        "decrypted_result": analytics["decrypted_result"],
    }


@router.get("/patient/{patient_id}")
def list_patient_vitals(
    patient_id: int,
    db: Session = Depends(get_db),
    acting_user: User = Depends(get_current_user),
):
    """
    List encrypted vitals snapshots for a patient with RBAC checks.

    - Patient: own record only (read-only).
    - Doctor/Nurse: assigned patients only.
    - Admin: READ-ONLY clinical oversight — may VIEW any patient's vitals history. (See note.)

    AUTHORIZED RULE CHANGE (admin READ-only clinical oversight)
    ----------------------------------------------------------
    The admin was previously blocked from reading clinical vitals. The product owner has now
    authorized admin READ access so an administrator can audit a patient's full visit history.
    This is READ-ONLY: admin can VIEW vitals here, but STILL cannot UPLOAD vitals (that gate is on
    POST /api/vitals/upload and remains doctor/nurse-only). Admin never performs clinical data ENTRY.
    """
    patient = db.query(Patient).filter(Patient.id == patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    if acting_user.role == "admin":
        # READ-ONLY oversight: an admin may view any patient's vitals history. We skip the strict
        # assigned-only check (oversight is not caseload-scoped). Writes remain blocked on upload.
        pass
    else:
        # Patient (own) / doctor / nurse (assigned) — unchanged strict access.
        _assert_patient_access(acting_user, patient)

    rows = (
        db.query(EncryptedVital)
        .filter(EncryptedVital.patient_id == patient_id)
        .order_by(EncryptedVital.id.desc())
        .all()
    )

    log_event(db, action="list_encrypted_vitals", resource_type="encrypted_vitals", resource_id=str(patient_id), user=acting_user)

    output = []
    for r in rows:
        snapshot = json.loads(r.analytics_snapshot_json) if r.analytics_snapshot_json else {}
        output.append(
            {
                "id": r.id,
                "patient_id": r.patient_id,
                "uploaded_by_user_id": r.uploaded_by_user_id,
                "he_scheme": r.he_scheme,
                "noise_score": r.noise_score,
                "bootstrapped": r.bootstrapped,
                "encrypted_result": snapshot.get("encrypted_result"),
                "decrypted_result": snapshot.get("decrypted_result"),
                "created_at": r.created_at,
            }
        )
    return output
