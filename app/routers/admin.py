

import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Patient, EHRRecord, EncryptedVital
from app.security import require_roles
from app.audit import log_event


# All routes here are admin-only; the prefix keeps the oversight API grouped and obvious.
router = APIRouter(prefix="/api/admin", tags=["Admin Oversight"])


@router.get("/assignments")
def list_assignments(
    db: Session = Depends(get_db),
    # RBAC GATE: ADMIN ONLY. This is an oversight roster across ALL doctors/patients, so no other
    # role may see it (a doctor must not browse other doctors' caseloads).
    acting_user: User = Depends(require_roles("admin")),
):
    """
    Return the whole doctor-to-patient assignment map, plus the list of patients with no doctor.

    SHAPE
    -----
    {
      "doctors": [
        {"doctor_id", "doctor_name", "username",
         "patients": [{"patient_id", "mrn", "full_name"}, ...]},
        ...
      ],
      "unassigned_patients": [{"patient_id", "mrn", "full_name"}, ...]
    }

    The admin UI uses `doctors` to render one compact table per doctor, and `unassigned_patients`
    to highlight who still needs assigning.
    """
    # Load every doctor once, ordered for a stable display.
    doctors = db.query(User).filter(User.role == "doctor").order_by(User.id.asc()).all()

    # Load every patient once, then bucket them in Python. This avoids one query per doctor (N+1)
    # and keeps the whole roster building in a single pass.
    patients = db.query(Patient).order_by(Patient.id.asc()).all()

    # Pre-build an empty patient list for each doctor id so we can append in O(1).
    buckets: dict[int, list] = {doc.id: [] for doc in doctors}
    unassigned_patients: list = []

    for p in patients:
        # A compact identity card — oversight needs id/MRN/name, never clinical content here.
        card = {"patient_id": p.id, "mrn": p.medical_record_number, "full_name": p.full_name}
        if p.assigned_doctor_id is None:
            # No doctor at all -> surface prominently so the admin can assign someone.
            unassigned_patients.append(card)
        elif p.assigned_doctor_id in buckets:
            # Normal case: file the patient under their assigned doctor.
            buckets[p.assigned_doctor_id].append(card)
        else:
            # Edge case: assigned to an id that is not in our doctors list (e.g. a deactivated or
            # role-changed account). Treat as "needs attention" rather than silently dropping it.
            unassigned_patients.append(card)

    doctors_out = [
        {
            "doctor_id": doc.id,
            "doctor_name": doc.full_name or doc.username,
            "username": doc.username,
            "patients": buckets[doc.id],
        }
        for doc in doctors
    ]

    log_event(db, action="admin_list_assignments", resource_type="patient", user=acting_user)
    return {"doctors": doctors_out, "unassigned_patients": unassigned_patients}


@router.get("/patients/{patient_id}/full")
def get_patient_full(
    patient_id: int,
    db: Session = Depends(get_db),
    # RBAC GATE: ADMIN ONLY, and READ-ONLY. This assembles a patient's whole visit history for
    # oversight. There is deliberately NO corresponding create/update endpoint here.
    acting_user: User = Depends(require_roles("admin")),
):
    """
    Return the FULL patient record for admin oversight: identity + assignments (with names) +
    all EHR records + full vitals history.

    This REUSES the exact same read shapes as the clinician endpoints (so the admin sees the same
    data), but performs no writes. It is the backend behind the admin "click a patient -> detail
    view" UX.
    """
    patient = db.query(Patient).filter(Patient.id == patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    # --- Resolve assignment names (never show the admin a bare numeric id) ---
    def _name(user_id):
        if user_id is None:
            return None
        u = db.query(User).filter(User.id == user_id).first()
        return (u.full_name or u.username) if u else None

    # --- EHR records (same read shape as GET /api/patients/{id}/ehr) ---
    ehr_rows = (
        db.query(EHRRecord)
        .filter(EHRRecord.patient_id == patient_id)
        .order_by(EHRRecord.id.desc())
        .all()
    )
    ehr_records = [
        {
            "id": r.id,
            "patient_id": r.patient_id,
            "diagnosis": r.diagnosis,
            "treatment_plan": r.treatment_plan,
            "notes": r.notes,
            "created_by_user_id": r.created_by_user_id,
            "created_at": r.created_at,
        }
        for r in ehr_rows
    ]

    # --- Vitals history (same read shape as GET /api/vitals/patient/{id}) ---
    vital_rows = (
        db.query(EncryptedVital)
        .filter(EncryptedVital.patient_id == patient_id)
        .order_by(EncryptedVital.id.desc())
        .all()
    )
    vitals_history = []
    for r in vital_rows:
        # The analytics snapshot is stored as a JSON string; parse it back for the UI (never show
        # the raw encrypted payload — just the already-computed result summary).
        snapshot = json.loads(r.analytics_snapshot_json) if r.analytics_snapshot_json else {}
        vitals_history.append(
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

    # Audit the oversight read: viewing a full clinical record is exactly the kind of access an
    # audit trail should capture.
    log_event(db, action="admin_view_patient_full", resource_type="patient", resource_id=str(patient.id), user=acting_user)

    return {
        "identity": {
            "patient_id": patient.id,
            "mrn": patient.medical_record_number,
            "full_name": patient.full_name,
            "date_of_birth": patient.date_of_birth,
            "sex": patient.sex,
            "assigned_doctor_id": patient.assigned_doctor_id,
            "assigned_doctor_name": _name(patient.assigned_doctor_id),
            "assigned_nurse_id": patient.assigned_nurse_id,
            "assigned_nurse_name": _name(patient.assigned_nurse_id),
        },
        "ehr_records": ehr_records,
        "vitals_history": vitals_history,
    }
