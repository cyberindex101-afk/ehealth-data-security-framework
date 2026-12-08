"""
Authentication routes for registration, password login, OTP verification, and profile fetch.

MFA flow:
1) user submits username/password
2) system returns temporary MFA token (mfa_verified=False)
3) user submits OTP + temp token
4) system returns access token (mfa_verified=True)
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
import pyotp

from sqlalchemy.exc import IntegrityError

from app.database import get_db
from app.models import User, Patient
from app.schemas import RegisterRequest, LoginRequest, VerifyOTPRequest
from app.services.identifiers import generate_unique_mrn
from app.security import (
    hash_password,
    verify_password,
    generate_otp_secret,
    create_token,
    decode_token,
    verify_otp_code,
    get_current_user,
    is_locked,
    record_auth_failure,
    clear_auth_failures,
)
from app.config import settings
from app.audit import log_event


router = APIRouter(prefix="/api/auth", tags=["Authentication"])

SELF_REGISTER_ROLES = ("patient",)
LOCKED_MESSAGE = "Too many failed attempts. Try again later."


@router.post("/register")
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    """
    Register a new user account with a role and MFA secret.

    For clarity and educational purpose, this endpoint returns OTP provisioning data so
    the UI can immediately configure an authenticator app.
    """
    role = payload.role.strip().lower()
    if role not in SELF_REGISTER_ROLES:
        raise HTTPException(status_code=403, detail="Staff accounts are created by an administrator")

    exists = db.query(User).filter(User.username == payload.username).first()
    if exists:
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

    log_event(db, action="register", resource_type="user", resource_id=str(user.id), details=f"role={role}", user=user)

    # -------------------------------------------------------------------------
    # AUTO-LINK A PATIENT RECORD ON PATIENT SELF-REGISTRATION
    # -------------------------------------------------------------------------
    # This is the direct answer to "will the MRN be generated automatically when the user logs in?"
    # => YES. The moment a user registers with role == "patient", we also create their clinical
    # Patient row so they immediately have:
    #   - a unique auto-generated MRN, and
    #   - linked_user_id pointing back to this login account.
    # That link is what lets /api/patients/me/* resolve "their own" data right after sign-up
    # (initially empty until a clinician adds EHR/vitals).
    #
    # We do NOT create a Patient row for non-patient roles (doctor/nurse/admin are staff accounts,
    # not data subjects).
    linked_patient_id = None
    linked_patient_mrn = None
    if role == "patient":
        # Retry loop guards against a rare MRN collision under concurrent registrations, mirroring
        # the create_patient logic: generate -> insert -> on UNIQUE violation, roll back + retry.
        for _attempt in range(5):
            mrn = generate_unique_mrn(db)
            patient = Patient(
                linked_user_id=user.id,       # link the clinical record to this new login account
                created_by_user_id=user.id,   # the patient effectively created their own record
                medical_record_number=mrn,
                full_name=payload.full_name,  # carry the human name from the registration form
            )
            db.add(patient)
            try:
                db.commit()
                db.refresh(patient)
                linked_patient_id = patient.id
                linked_patient_mrn = patient.medical_record_number
                break
            except IntegrityError:
                db.rollback()
                continue
        log_event(
            db,
            action="auto_create_patient_on_register",
            resource_type="patient",
            resource_id=str(linked_patient_id) if linked_patient_id else None,
            details=f"mrn={linked_patient_mrn}",
            user=user,
        )

    provisioning_uri = pyotp.TOTP(otp_secret).provisioning_uri(name=user.username, issuer_name="EHealthFramework")

    return {
        "message": "Registration successful. Configure OTP in your authenticator app.",
        "user_id": user.id,
        "otp_secret": otp_secret,
        "otp_provisioning_uri": provisioning_uri,
        # Surface the freshly minted patient identity (None for non-patient roles).
        "patient_id": linked_patient_id,
        "medical_record_number": linked_patient_mrn,
    }


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    """
    Validate password and issue short-lived MFA token.

    This token cannot access protected resources because `mfa_verified=False`.
    """
    user = db.query(User).filter(User.username == payload.username, User.is_active.is_(True)).first()
    if user and is_locked(user):
        log_event(db, action="login_locked", resource_type="auth", user=user)
        raise HTTPException(status_code=429, detail=LOCKED_MESSAGE)
    if not user or not verify_password(payload.password, user.password_hash):
        if user:
            record_auth_failure(db, user)
        log_event(db, action="login_failed", resource_type="auth", details=f"username={payload.username}")
        raise HTTPException(status_code=401, detail="Invalid username or password")

    temp_token = create_token(
        subject=user.username,
        role=user.role,
        minutes=settings.jwt_mfa_minutes,
        mfa_verified=False,
        token_kind="mfa_temp",
    )

    log_event(db, action="login_password_ok", resource_type="auth", user=user)

    return {
        "message": "Password validated. Submit OTP to complete MFA.",
        "temp_token": temp_token,
        "otp_required": True,
    }


@router.post("/verify-otp")
def verify_otp(payload: VerifyOTPRequest, db: Session = Depends(get_db)):
    """
    Validate OTP against user's TOTP secret and issue final access token.
    """
    token_payload = decode_token(payload.temp_token)
    if token_payload.get("kind") != "mfa_temp":
        raise HTTPException(status_code=400, detail="Invalid token type for OTP verification")

    username = token_payload.get("sub")
    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    if is_locked(user):
        log_event(db, action="login_locked", resource_type="auth", user=user)
        raise HTTPException(status_code=429, detail=LOCKED_MESSAGE)

    otp_step = verify_otp_code(user.otp_secret, payload.otp_code, user.last_otp_step)
    if otp_step is None:
        record_auth_failure(db, user)
        log_event(db, action="otp_failed", resource_type="auth", user=user)
        raise HTTPException(status_code=401, detail="Invalid OTP code")

    user.last_otp_step = otp_step
    db.commit()
    clear_auth_failures(db, user)

    access_token = create_token(
        subject=user.username,
        role=user.role,
        minutes=settings.jwt_access_minutes,
        mfa_verified=True,
        token_kind="access",
    )

    log_event(db, action="login_success", resource_type="auth", user=user)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "role": user.role,
        "username": user.username,
    }


@router.get("/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Return authenticated user profile and log profile access."""
    log_event(db, action="profile_view", resource_type="user", resource_id=str(user.id), user=user)
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role,
        "created_at": user.created_at,
    }
