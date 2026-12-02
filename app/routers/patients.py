"""
Patient and EHR management routes.

These routes implement the patient-management and EHR modules that sit on top of the
"Authentication and Access Control Layer" from the research framework.

ROLE MAPPING (Option A) enforced in THIS file — read this before touching anything below:

    | Action                         | Patient        | Nurse          | Doctor | Admin |
    |--------------------------------|----------------|----------------|--------|-------|
    | Create patient profile         | NO             | YES            | YES    | YES   |
    | Patients list                  | NO (403)       | YES (assigned) | YES    | YES   |
    | CREATE EHR record              | NO (403)       | NO (403)       | YES    | NO    |
    | VIEW EHR records (by id)       | YES (own, RO)  | YES (assigned) | YES    | NO    |
    | VIEW own EHR (/me/ehr)         | YES            | -              | -      | -     |
    | VIEW own vitals (/me/vitals)   | YES            | -              | -      | -     |

"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Patient, EHRRecord, EncryptedVital
from app.schemas import PatientCreateRequest, EHRCreateRequest, AssignmentRequest
from app.security import require_roles, get_current_user
from app.audit import log_event
from app.services.identifiers import generate_unique_mrn


router = APIRouter(prefix="/api/patients", tags=["Patients & EHR"])


# =============================================================================
# Internal helper: strict "assigned-only" access check
# =============================================================================
def _assert_clinician_assigned(acting_user: User, patient: Patient) -> None:
   
    if acting_user.role == "doctor" and patient.assigned_doctor_id != acting_user.id:
        raise HTTPException(status_code=403, detail="Doctor not assigned to this patient")
    if acting_user.role == "nurse" and patient.assigned_nurse_id != acting_user.id:
        raise HTTPException(status_code=403, detail="Nurse not assigned to this patient")


# =============================================================================
# Internal helper: turn a user id into a human-readable name
# =============================================================================
def _resolve_user_name(db: Session, user_id: int | None) -> str | None:
    """
    Convert an assigned_doctor_id / assigned_nurse_id (a raw integer FK) into a friendly display
    name for the UI.

    WHY THIS EXISTS
    ---------------
    The assignment endpoints and the admin oversight views should never show the user a bare numeric
    id (e.g. "assigned to 7") — that is meaningless and also violates our "never show raw internals"
    UX rule. This helper looks up the User row and returns the best available label:
      - the account's full_name when present,
      - otherwise the username,
      - and None when there is no such user (e.g. the slot is unassigned / id is None).
    Returning None (rather than raising) lets callers simply render "null"/"unassigned" in the UI.
    """
    if user_id is None:
        return None
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        # The slot points at a user that no longer exists — treat it like "unknown", not an error.
        return None
    # Prefer the human name; fall back to the login username so there is always *something* to show.
    return user.full_name or user.username


# =============================================================================
# Create patient profile — Doctor, Nurse, Admin (NOT Patient)
# =============================================================================
@router.post("/")
def create_patient(
    payload: PatientCreateRequest,
    db: Session = Depends(get_db),
    # RBAC GATE: patients cannot create patient profiles. Admin is allowed here purely for
    # system setup/management (registering a patient record); admin still cannot write
    # clinical content (EHR/vitals) — those gates live on their own endpoints.
    acting_user: User = Depends(require_roles("admin", "doctor", "nurse")),
):
    """
    Create a patient profile and optional role assignments.

    MRN behavior (new):
    - If the caller supplies medical_record_number, we validate uniqueness (409 on duplicate),
      exactly as before.
    - If it is omitted, the server AUTO-GENERATES a unique MRN (MRN-{YEAR}-{000001}). Clinicians
      never have to invent an MRN.

    Convenience behavior:
    - If a doctor creates a patient without an explicit assigned_doctor_id, auto-assign the doctor
      to themselves so the strict "assigned-only" rule still lets them see the patient afterwards.
    - Same for a nurse and assigned_nurse_id.
    - Persist created_by_user_id for auditing/ownership traceability.
    """
    # CASE 1: caller supplied an MRN explicitly -> keep the existing uniqueness validation.
    if payload.medical_record_number:
        exists = (
            db.query(Patient)
            .filter(Patient.medical_record_number == payload.medical_record_number)
            .first()
        )
        if exists:
            raise HTTPException(status_code=409, detail="Medical record number already exists")

    # GUARD: a login account must map to AT MOST ONE patient record. Because patients now get a
    # Patient row auto-created at registration, creating another record for the same linked_user_id
    # would produce duplicates and make /api/patients/me/* ambiguous. Reject that with 409.
    if payload.linked_user_id is not None:
        already_linked = (
            db.query(Patient.id)
            .filter(Patient.linked_user_id == payload.linked_user_id)
            .first()
        )
        if already_linked:
            raise HTTPException(
                status_code=409,
                detail="A patient record is already linked to this user account",
            )

    # Start from incoming optional assignments, then apply role-aware defaults.
    assigned_doctor_id = payload.assigned_doctor_id
    assigned_nurse_id = payload.assigned_nurse_id

    if acting_user.role == "doctor" and assigned_doctor_id is None:
        assigned_doctor_id = acting_user.id
    if acting_user.role == "nurse" and assigned_nurse_id is None:
        assigned_nurse_id = acting_user.id

    # We attempt the insert in a retry loop. This matters for AUTO-GENERATED MRNs: two concurrent
    # requests could compute the same "next" MRN, and the UNIQUE constraint on the column will make
    # one of them fail with IntegrityError. On that failure we roll back and regenerate a fresh MRN.
    # (When the MRN was supplied explicitly we do NOT regenerate — we surface the duplicate as 409.)
    max_attempts = 5
    last_error: IntegrityError | None = None
    for _attempt in range(max_attempts):
        # Decide the MRN for THIS attempt: explicit value stays fixed; auto value is regenerated.
        mrn = payload.medical_record_number or generate_unique_mrn(db)

        patient = Patient(
            linked_user_id=payload.linked_user_id,
            assigned_doctor_id=assigned_doctor_id,
            assigned_nurse_id=assigned_nurse_id,
            created_by_user_id=acting_user.id,
            medical_record_number=mrn,
            full_name=payload.full_name,
            date_of_birth=payload.date_of_birth,
            sex=payload.sex,
        )
        db.add(patient)
        try:
            db.commit()
            db.refresh(patient)
            break  # success -> leave the retry loop
        except IntegrityError as exc:
            # Roll back the failed transaction so the session is usable again.
            db.rollback()
            last_error = exc
            # If the caller supplied the MRN, the collision is a genuine duplicate -> 409.
            if payload.medical_record_number:
                raise HTTPException(status_code=409, detail="Medical record number already exists") from exc
            # Otherwise loop and try a freshly generated MRN.
            continue
    else:
        # Exhausted all retries for an auto-generated MRN (extremely unlikely).
        raise HTTPException(status_code=500, detail="Could not allocate a unique MRN") from last_error

    log_event(db, action="create_patient", resource_type="patient", resource_id=str(patient.id), user=acting_user)
    # Return patient_id + MRN + name prominently so the UI success alert can show exactly what the
    # clinician needs to use the EHR/vitals forms afterwards.
    return {
        "message": "Patient created",
        "patient_id": patient.id,
        "medical_record_number": patient.medical_record_number,
        "full_name": patient.full_name,
        "assigned_doctor_id": patient.assigned_doctor_id,
        "assigned_nurse_id": patient.assigned_nurse_id,
        "created_by_user_id": patient.created_by_user_id,
    }


# =============================================================================
# Patients list — Doctor/Nurse (assigned) and Admin (all). Patient = 403.
# =============================================================================
@router.get("/")
def list_patients(
    db: Session = Depends(get_db),
    acting_user: User = Depends(get_current_user),
):
    """
    Role-aware patient listing.

    - Admin: all patients (oversight).
    - Doctor: only patients where assigned_doctor_id == self.
    - Nurse: only patients where assigned_nurse_id == self.
    - Patient: REJECTED with 403 — patients must not browse a roster of other patients.
      A patient reads only their own data via /api/patients/me/ehr and /api/patients/me/vitals.
    """
    # RBAC GATE: block the patient role outright (Option A — "Patients list: NO").
    if acting_user.role == "patient":
        raise HTTPException(status_code=403, detail="Patients cannot browse the patient list")

    query = db.query(Patient)

    if acting_user.role == "admin":
        rows = query.order_by(Patient.id.asc()).all()
    elif acting_user.role == "doctor":
        # Strict assigned-only visibility.
        rows = query.filter(Patient.assigned_doctor_id == acting_user.id).order_by(Patient.id.asc()).all()
    elif acting_user.role == "nurse":
        rows = query.filter(Patient.assigned_nurse_id == acting_user.id).order_by(Patient.id.asc()).all()
    else:
        # Defensive default: unknown roles see nothing.
        rows = []

    log_event(db, action="list_patients", resource_type="patient", user=acting_user)
    return [
        {
            "id": p.id,
            "mrn": p.medical_record_number,
            # Human-readable name surfaced in every patient listing (falls back to "-" in the UI).
            "full_name": p.full_name,
            "date_of_birth": p.date_of_birth,
            "sex": p.sex,
            "linked_user_id": p.linked_user_id,
            "assigned_doctor_id": p.assigned_doctor_id,
            "assigned_nurse_id": p.assigned_nurse_id,
            "created_by_user_id": p.created_by_user_id,
            "created_at": p.created_at,
        }
        for p in rows
    ]


# =============================================================================
# Patient-SELF endpoints — Patient role only
# -----------------------------------------------------------------------------
# These MUST be declared BEFORE the "/{patient_id}/ehr" route. "me" is a literal path and
# {patient_id} is typed as int, so FastAPI would reject "me" with a 422 on the typed route;
# declaring the literal routes first keeps the intent explicit and avoids any ambiguity.
# =============================================================================
def _resolve_linked_patient(db: Session, acting_user: User) -> Patient:
    """Find the Patient row linked to the currently authenticated patient user."""
    patient = db.query(Patient).filter(Patient.linked_user_id == acting_user.id).first()
    if not patient:
        # The user is a patient but no clinical Patient record is linked yet.
        raise HTTPException(status_code=404, detail="No patient record is linked to your account yet")
    return patient


@router.get("/me/profile")
def get_my_profile(
    db: Session = Depends(get_db),
    # RBAC GATE: patient role only. This is a SAFE identity endpoint — it returns ONLY the
    # patient's own identity (id, MRN, name), never clinical data.
    acting_user: User = Depends(require_roles("patient")),
):
    """
    Return the acting patient's own identity card.

    WHY THIS EXISTS
    ---------------
    After a patient self-registers, they need to SEE their own patient_id and MRN so they can share
    the MRN with their doctor. This endpoint resolves the Patient row via linked_user_id (the login
    account -> patient record link) and returns just the identity fields.
    """
    patient = _resolve_linked_patient(db, acting_user)
    log_event(db, action="view_my_profile", resource_type="patient", resource_id=str(patient.id), user=acting_user)
    return {
        "patient_id": patient.id,
        "medical_record_number": patient.medical_record_number,
        # Prefer the Patient.full_name; fall back to the login account's name for older rows.
        "full_name": patient.full_name or acting_user.full_name,
    }


@router.get("/lookup")
def lookup_patient_by_mrn(
    mrn: str = Query(..., description="Exact MRN, e.g. MRN-2026-000123"),
    db: Session = Depends(get_db),
    # RBAC GATE: clinicians + admin may resolve an MRN to a patient_id. Patients are NOT allowed
    # (they must not probe other patients). This returns IDENTITY ONLY — never clinical data — so
    # it does NOT relax Option A's "no full-list browsing / assigned-only clinical access" rules.
    acting_user: User = Depends(require_roles("doctor", "nurse", "admin")),
):
    """
    Resolve an exact MRN to minimal patient identity (patient_id, MRN, full_name).

    WHY THIS EXISTS
    ---------------
    A self-registered patient gets an auto MRN. The patient tells their doctor that MRN; the doctor
    uses this lookup to obtain the patient_id to plug into the EHR/vitals forms — without browsing
    the whole patient roster. Only identity is returned, so no clinical data leaks here.
    """
    patient = db.query(Patient).filter(Patient.medical_record_number == mrn).first()
    if not patient:
        raise HTTPException(status_code=404, detail="No patient found with that MRN")

    log_event(db, action="lookup_patient_by_mrn", resource_type="patient", resource_id=str(patient.id), user=acting_user)
    return {
        "patient_id": patient.id,
        "medical_record_number": patient.medical_record_number,
        "full_name": patient.full_name,
    }


@router.get("/me/ehr")
def list_my_ehr_records(
    db: Session = Depends(get_db),
    # RBAC GATE: patient role only. This is the patient's read-only window into their OWN EHR.
    acting_user: User = Depends(require_roles("patient")),
):
    """Return the EHR records for the Patient linked to the current patient user (read-only)."""
    patient = _resolve_linked_patient(db, acting_user)

    rows = db.query(EHRRecord).filter(EHRRecord.patient_id == patient.id).order_by(EHRRecord.id.desc()).all()
    log_event(db, action="list_my_ehr", resource_type="ehr_record", resource_id=str(patient.id), user=acting_user)

    return [
        {
            "id": r.id,
            "patient_id": r.patient_id,
            "diagnosis": r.diagnosis,
            "treatment_plan": r.treatment_plan,
            "notes": r.notes,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.get("/me/vitals")
def list_my_vitals(
    db: Session = Depends(get_db),
    # RBAC GATE: patient role only. Read-only window into the patient's OWN vitals analytics.
    acting_user: User = Depends(require_roles("patient")),
):
    """Return the vitals analytics snapshots for the Patient linked to the current patient user."""
    import json

    patient = _resolve_linked_patient(db, acting_user)

    rows = (
        db.query(EncryptedVital)
        .filter(EncryptedVital.patient_id == patient.id)
        .order_by(EncryptedVital.id.desc())
        .all()
    )
    log_event(db, action="list_my_vitals", resource_type="encrypted_vitals", resource_id=str(patient.id), user=acting_user)

    output = []
    for r in rows:
        snapshot = json.loads(r.analytics_snapshot_json) if r.analytics_snapshot_json else {}
        output.append(
            {
                "id": r.id,
                "patient_id": r.patient_id,
                "he_scheme": r.he_scheme,
                "noise_score": r.noise_score,
                "bootstrapped": r.bootstrapped,
                "encrypted_result": snapshot.get("encrypted_result"),
                "decrypted_result": snapshot.get("decrypted_result"),
                "created_at": r.created_at,
            }
        )
    return output


# =============================================================================
# Create EHR record — Doctor ONLY
# =============================================================================
@router.post("/ehr")
def create_ehr_record(
    payload: EHRCreateRequest,
    db: Session = Depends(get_db),
    # RBAC GATE: ONLY doctors may author EHR records. Writing a diagnosis/treatment plan is a
    # clinical act (Option A — "CREATE EHR: Doctor only"). Nurse, patient and admin get 403.
    acting_user: User = Depends(require_roles("doctor")),
):
    """Add an EHR record for a patient. Doctor must be assigned to that patient."""
    patient = db.query(Patient).filter(Patient.id == payload.patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    # Even a doctor may only write EHR for a patient assigned to them.
    _assert_clinician_assigned(acting_user, patient)

    record = EHRRecord(
        patient_id=payload.patient_id,
        created_by_user_id=acting_user.id,
        diagnosis=payload.diagnosis,
        treatment_plan=payload.treatment_plan,
        notes=payload.notes,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    log_event(db, action="create_ehr", resource_type="ehr_record", resource_id=str(record.id), user=acting_user)
    return {"message": "EHR record created", "ehr_id": record.id}


# =============================================================================
# View EHR records by patient id — Patient(own) / Doctor,Nurse(assigned). Admin = 403.
# =============================================================================
@router.get("/{patient_id}/ehr")
def list_ehr_records(
    patient_id: int,
    db: Session = Depends(get_db),
    acting_user: User = Depends(get_current_user),
):
    """
    List EHR records for one patient with role-aware access checks.

    - Patient: may read ONLY their own linked record (read-only).
    - Doctor/Nurse: may read ONLY patients assigned to them (read-only for nurse).
    - Admin: READ-ONLY clinical oversight — may VIEW any patient's EHR. (See the note below.)

    AUTHORIZED RULE CHANGE (admin READ-only clinical oversight)
    ----------------------------------------------------------
    Previously the admin was rejected here (admin was pure user/audit oversight). The product
    owner has now authorized admin READ access to clinical history so an administrator can audit
    care and resolve assignment disputes. This relaxation is READ-ONLY: the admin can VIEW EHR
    but STILL cannot CREATE EHR (that gate lives on POST /api/patients/ehr and remains doctor-only)
    or upload vitals. We never let admin perform clinical data ENTRY.
    """
    patient = db.query(Patient).filter(Patient.id == patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    if acting_user.role == "admin":
        # READ-ONLY oversight: an admin may view any patient's EHR. No assignment check applies,
        # because oversight is not scoped to a single clinician's caseload. (Writes stay blocked
        # on the create endpoint, so this cannot become a clinical-entry path.)
        pass
    elif acting_user.role == "patient":
        if patient.linked_user_id != acting_user.id:
            raise HTTPException(status_code=403, detail="Patients can only access their own records")
    else:
        # Doctor/Nurse: strict assigned-only.
        _assert_clinician_assigned(acting_user, patient)

    rows = db.query(EHRRecord).filter(EHRRecord.patient_id == patient_id).order_by(EHRRecord.id.desc()).all()
    log_event(db, action="list_ehr", resource_type="ehr_record", resource_id=str(patient_id), user=acting_user)

    return [
        {
            "id": r.id,
            "patient_id": r.patient_id,
            "diagnosis": r.diagnosis,
            "treatment_plan": r.treatment_plan,
            "notes": r.notes,
            "created_by_user_id": r.created_by_user_id,
            "created_at": r.created_at,
        }
        for r in rows
    ]



# =============================================================================
# ASSIGNMENT WORKFLOW
# -----------------------------------------------------------------------------
# The research document defines the four roles but does NOT prescribe HOW a patient
# becomes assigned to a clinician. We design a safe workflow on top:
#   - A doctor/nurse may CLAIM a patient only when that role's slot is empty (or already
#     themselves). They can never STEAL a patient already assigned to someone else — that
#     would let any clinician silently take over another's caseload.
#   - Only an ADMIN can reassign/move a patient between clinicians (the /assign endpoint).
# This keeps day-to-day "pick up an unassigned patient" friction-free while keeping the
# sensitive "move a patient away from their clinician" action under admin control.
# =============================================================================


@router.post("/{patient_id}/claim")
def claim_patient(
    patient_id: int,
    db: Session = Depends(get_db),
    # RBAC GATE: only a doctor or nurse can claim a patient for themselves. Admin does not "claim"
    # (admin uses /assign to place clinicians); patient obviously cannot.
    acting_user: User = Depends(require_roles("doctor", "nurse")),
):
    """
    Let the acting clinician claim an UNASSIGNED patient into their own slot.

    BEHAVIOUR (no self-steal — this is the core safety rule):
    - Doctor:
        * assigned_doctor_id is NULL  -> set it to the acting doctor, commit, audit, return names.
        * assigned_doctor_id == me    -> no-op success ("already yours"); harmless re-click.
        * assigned_doctor_id == other -> 409 Conflict. The doctor must ask an admin to reassign.
    - Nurse: identical logic mirrored onto assigned_nurse_id.
    """
    patient = db.query(Patient).filter(Patient.id == patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    if acting_user.role == "doctor":
        current = patient.assigned_doctor_id
        if current is None:
            # Free slot -> take it.
            patient.assigned_doctor_id = acting_user.id
            db.commit()
            db.refresh(patient)
            log_event(db, action="claim_patient_doctor", resource_type="patient", resource_id=str(patient.id), user=acting_user)
            return {
                "message": "You are now the assigned doctor for this patient.",
                "assigned_doctor_id": patient.assigned_doctor_id,
                "assigned_doctor_name": _resolve_user_name(db, patient.assigned_doctor_id),
            }
        if current == acting_user.id:
            # Already mine -> treat a re-click as success so the UI can simply re-submit the form.
            return {
                "message": "This patient is already assigned to you.",
                "assigned_doctor_id": patient.assigned_doctor_id,
                "assigned_doctor_name": _resolve_user_name(db, patient.assigned_doctor_id),
            }
        # Assigned to a DIFFERENT doctor -> never allow a silent takeover.
        other_name = _resolve_user_name(db, current) or "another doctor"
        raise HTTPException(
            status_code=409,
            detail=f"This patient is already assigned to Dr. {other_name}. Ask an admin to reassign.",
        )

    # --- Nurse branch (mirror of the doctor logic on the nurse slot) ---
    current = patient.assigned_nurse_id
    if current is None:
        patient.assigned_nurse_id = acting_user.id
        db.commit()
        db.refresh(patient)
        log_event(db, action="claim_patient_nurse", resource_type="patient", resource_id=str(patient.id), user=acting_user)
        return {
            "message": "You are now the assigned nurse for this patient.",
            "assigned_nurse_id": patient.assigned_nurse_id,
            "assigned_nurse_name": _resolve_user_name(db, patient.assigned_nurse_id),
        }
    if current == acting_user.id:
        return {
            "message": "This patient is already assigned to you.",
            "assigned_nurse_id": patient.assigned_nurse_id,
            "assigned_nurse_name": _resolve_user_name(db, patient.assigned_nurse_id),
        }
    other_name = _resolve_user_name(db, current) or "another nurse"
    raise HTTPException(
        status_code=409,
        detail=f"This patient is already assigned to Nurse {other_name}. Ask an admin to reassign.",
    )


@router.get("/{patient_id}/assignment-status")
def get_assignment_status(
    patient_id: int,
    db: Session = Depends(get_db),
    # RBAC GATE: clinicians + admin may inspect who a patient is assigned to. (Patients are not
    # allowed — they do not see clinician-assignment internals.)
    acting_user: User = Depends(require_roles("doctor", "nurse", "admin")),
):
    """
    Report the current doctor/nurse assignment for a patient, plus whether the ACTING clinician
    could claim it.

    WHY `claimable_by_me`
    ---------------------
    The frontend uses this to decide whether to show a "Claim / Assign to me" button. It is true
    for a doctor when the doctor slot is empty OR already themselves (same for a nurse on the nurse
    slot). For an admin it is always false — admins reassign via /assign, they do not "claim".
    """
    patient = db.query(Patient).filter(Patient.id == patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    # Work out, per acting role, whether this patient is claimable by the caller.
    claimable_by_me = False
    if acting_user.role == "doctor":
        claimable_by_me = patient.assigned_doctor_id in (None, acting_user.id)
    elif acting_user.role == "nurse":
        claimable_by_me = patient.assigned_nurse_id in (None, acting_user.id)
    # admin: stays False on purpose.

    return {
        "patient_id": patient.id,
        "assigned_doctor_id": patient.assigned_doctor_id,
        "assigned_doctor_name": _resolve_user_name(db, patient.assigned_doctor_id),
        "assigned_nurse_id": patient.assigned_nurse_id,
        "assigned_nurse_name": _resolve_user_name(db, patient.assigned_nurse_id),
        "claimable_by_me": claimable_by_me,
    }


@router.post("/{patient_id}/assign")
def assign_patient(
    patient_id: int,
    payload: AssignmentRequest,
    db: Session = Depends(get_db),
    # RBAC GATE: ADMIN ONLY. This is the single path that can MOVE a patient between clinicians,
    # which is exactly why it is locked to admins (no self-steal by doctors/nurses).
    acting_user: User = Depends(require_roles("admin")),
):
    """
    Admin-only general assignment: set, change, or clear a patient's doctor and/or nurse.

    THREE-WAY FIELD SEMANTICS (see AssignmentRequest for the rationale):
      - field OMITTED  -> leave that slot unchanged.
      - field = null   -> explicitly UNASSIGN that slot.
      - field = <id>   -> assign to that user, after validating the user exists AND has the right role.
    Role validation: doctor_id must reference a user whose role == 'doctor' (else 400); nurse_id must
    reference a user whose role == 'nurse' (else 400). This prevents nonsense assignments like putting
    a nurse into the doctor slot.
    """
    patient = db.query(Patient).filter(Patient.id == patient_id).first()
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    # `model_fields_set` tells us which keys were actually present in the JSON body, so we can
    # distinguish "omitted" (leave alone) from "null" (clear) — see the schema docstring.
    provided = payload.model_fields_set

    # --- Doctor slot ---
    if "doctor_id" in provided:
        if payload.doctor_id is None:
            # Explicit unassign.
            patient.assigned_doctor_id = None
        else:
            # Validate the target user exists and is actually a doctor.
            doctor = db.query(User).filter(User.id == payload.doctor_id).first()
            if not doctor:
                raise HTTPException(status_code=400, detail="doctor_id does not match any user")
            if doctor.role != "doctor":
                raise HTTPException(status_code=400, detail="doctor_id must reference a user with the 'doctor' role")
            patient.assigned_doctor_id = doctor.id

    # --- Nurse slot ---
    if "nurse_id" in provided:
        if payload.nurse_id is None:
            patient.assigned_nurse_id = None
        else:
            nurse = db.query(User).filter(User.id == payload.nurse_id).first()
            if not nurse:
                raise HTTPException(status_code=400, detail="nurse_id does not match any user")
            if nurse.role != "nurse":
                raise HTTPException(status_code=400, detail="nurse_id must reference a user with the 'nurse' role")
            patient.assigned_nurse_id = nurse.id

    db.commit()
    db.refresh(patient)
    log_event(db, action="admin_assign_patient", resource_type="patient", resource_id=str(patient.id), user=acting_user)

    # Return the updated assignment WITH names so the admin UI can confirm the change in plain words.
    return {
        "message": "Assignment updated.",
        "patient_id": patient.id,
        "assigned_doctor_id": patient.assigned_doctor_id,
        "assigned_doctor_name": _resolve_user_name(db, patient.assigned_doctor_id),
        "assigned_nurse_id": patient.assigned_nurse_id,
        "assigned_nurse_name": _resolve_user_name(db, patient.assigned_nurse_id),
    }
