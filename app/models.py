"""
ORM models representing all required framework tables.

Tables required by task:
- users
- patients
- ehr_records
- encrypted_vitals
- audit_logs
- encryption_keys
"""

from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text, Boolean, Float
from sqlalchemy.orm import relationship
from app.database import Base


class User(Base):
    """
    User accounts for all role types: Admin, Doctor, Nurse, Patient.

    Security-centric fields:
    - password_hash: hashed password (never store plaintext)
    - otp_secret: seed for TOTP-based MFA
    - is_active: allows operational deactivation without deleting audit history
    """

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    full_name = Column(String(160), nullable=False)
    role = Column(String(20), nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    otp_secret = Column(String(64), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    failed_login_count = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    last_otp_step = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # We explicitly pin this relationship to Patient.linked_user_id to avoid ambiguity,
    # because Patient also references User through assigned_doctor_id and assigned_nurse_id.
    patient_profile = relationship(
        "Patient",
        back_populates="linked_user",
        uselist=False,
        foreign_keys="Patient.linked_user_id",
    )


class Patient(Base):
    """
    Patient demographic and ownership metadata.

    - linked_user_id points to the account that can self-view this patient profile.
    - assigned_doctor_id and assigned_nurse_id support role-specific dashboards.
    - created_by_user_id captures who originally created this patient record.
      This is important for "created-by chain" access logic in demo workflows.
    """

    __tablename__ = "patients"

    id = Column(Integer, primary_key=True, index=True)
    linked_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    assigned_doctor_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    assigned_nurse_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    medical_record_number = Column(String(100), unique=True, nullable=False, index=True)
    # Human-readable patient name shown wherever patients are listed. It is NULLABLE on purpose:
    # existing patient rows created before this column was added have no value, and we backfill
    # them from the linked user's full_name during migration. Keeping it nullable avoids breaking
    # legacy rows and avoids a failed migration on a populated table.
    full_name = Column(String(160), nullable=True)
    date_of_birth = Column(String(20), nullable=True)
    sex = Column(String(20), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    linked_user = relationship("User", foreign_keys=[linked_user_id], back_populates="patient_profile")


class EHRRecord(Base):
    """
    EHR narrative/structured entries.

    These records represent baseline clinical context (notes, diagnosis, treatment plan)
    and are separated from encrypted sensor/vital payloads for clarity.
    """

    __tablename__ = "ehr_records"

    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patients.id"), nullable=False, index=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    diagnosis = Column(Text, nullable=True)
    treatment_plan = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class EncryptedVital(Base):
    """
    Encrypted blood pressure payloads and processing metadata.

    `encrypted_payload_json` stores ciphertext envelopes (JSON-serialized string).
    `analytics_snapshot_json` stores encrypted and decrypted output snapshots from
    secure processing so users can inspect both forms.
    """

    __tablename__ = "encrypted_vitals"

    id = Column(Integer, primary_key=True, index=True)
    patient_id = Column(Integer, ForeignKey("patients.id"), nullable=False, index=True)
    uploaded_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    he_scheme = Column(String(40), nullable=False)
    encrypted_payload_json = Column(Text, nullable=False)
    analytics_snapshot_json = Column(Text, nullable=True)
    noise_score = Column(Float, default=0.0, nullable=False)
    bootstrapped = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AuditLog(Base):
    """
    Audit and monitoring event store.

    This table is intentionally append-only in behavior. We never mutate old rows because
    immutable logs are fundamental to compliance and forensic analysis.
    """

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    username = Column(String(80), nullable=True)
    action = Column(String(120), nullable=False, index=True)
    resource_type = Column(String(80), nullable=False)
    resource_id = Column(String(120), nullable=True)
    details = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class EncryptionKey(Base):
    """
    Stores key metadata used by the HE engine.

    For the Paillier fallback we store serialized public/private components for demo.
    In production this should point to a real key vault and hardware-backed KMS.
    """

    __tablename__ = "encryption_keys"

    id = Column(Integer, primary_key=True, index=True)
    key_label = Column(String(100), unique=True, nullable=False, index=True)
    scheme = Column(String(40), nullable=False)
    public_key_json = Column(Text, nullable=False)
    private_key_json = Column(Text, nullable=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
