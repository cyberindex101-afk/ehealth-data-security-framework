"""
Pydantic schemas define API contracts for requests and responses.

Having explicit schemas makes the API self-documenting and avoids accidental leakage
of sensitive fields such as password hashes.
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any


PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_BYTES = 72


def _check_password(value: str) -> str:
    if len(value) < PASSWORD_MIN_LENGTH:
        raise ValueError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters")
    if len(value.encode("utf-8")) > PASSWORD_MAX_BYTES:
        raise ValueError(f"Password must be at most {PASSWORD_MAX_BYTES} bytes")
    return value


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    full_name: str = Field(min_length=1, max_length=160)
    role: str = "patient"
    password: str

    @field_validator("password")
    @classmethod
    def password_policy(cls, value: str) -> str:
        return _check_password(value)


class StaffCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    full_name: str = Field(min_length=1, max_length=160)
    role: str
    password: str

    @field_validator("password")
    @classmethod
    def password_policy(cls, value: str) -> str:
        return _check_password(value)


class LoginRequest(BaseModel):
    username: str
    password: str


class VerifyOTPRequest(BaseModel):
    temp_token: str
    otp_code: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class PatientCreateRequest(BaseModel):
    # MRN is now OPTIONAL. Clinicians should never have to invent one:
    # - If the caller supplies a value, we keep validating uniqueness (409 on duplicate).
    # - If it is omitted (None), the server auto-generates a unique MRN (MRN-{YEAR}-{000001}).
    medical_record_number: Optional[str] = None
    # Human-readable patient name, displayed wherever patients are listed. Optional so admins can
    # still create a bare record, but the dashboard form sends it for every new patient.
    full_name: Optional[str] = None
    date_of_birth: Optional[str] = None
    sex: Optional[str] = None
    linked_user_id: Optional[int] = None
    assigned_doctor_id: Optional[int] = None
    assigned_nurse_id: Optional[int] = None


class EHRCreateRequest(BaseModel):
    patient_id: int
    diagnosis: Optional[str] = None
    treatment_plan: Optional[str] = None
    notes: Optional[str] = None


class AssignmentRequest(BaseModel):
    """
    Body for the ADMIN-only general assignment endpoint (POST /api/patients/{id}/assign).

    WHY THE "OMITTED vs null" DISTINCTION MATTERS
    ---------------------------------------------
    An admin may want to change ONLY the doctor and leave the nurse untouched, OR explicitly
    UNASSIGN a slot. We cannot express both with a plain Optional[int] alone, because both
    "field not sent" and "field sent as null" arrive as None. Pydantic v2 lets us tell them
    apart via `model_fields_set` (the set of field names that were actually present in the JSON):
      - field OMITTED  -> leave that assignment unchanged.
      - field = null   -> explicitly clear (unassign) that slot.
      - field = <int>  -> assign to that user id (validated to the correct role in the endpoint).
    So we keep the fields Optional here and do the three-way decision in the route handler.
    """
    doctor_id: Optional[int] = None
    nurse_id: Optional[int] = None


class VitalUploadRequest(BaseModel):
    patient_id: int
    systolic_series: List[float] = Field(default_factory=list)
    diastolic_series: List[float] = Field(default_factory=list)


class AnalyticsResponse(BaseModel):
    encrypted_result: Dict[str, Any]
    decrypted_result: Dict[str, Any]


class DashboardResponse(BaseModel):
    role: str
    username: str
    summary: Dict[str, Any]
