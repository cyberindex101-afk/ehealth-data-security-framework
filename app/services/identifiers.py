"""
Patient identifier (MRN) generation service.


DESIGN OF THE MRN
-----------------
Format:  MRN-{YEAR}-{6-digit zero-padded sequence}
Example: MRN-2026-000123

- The YEAR segment makes the identifier human-readable and naturally partitions sequences by year.
- The 6-digit zero-padded sequence is per-year: the first patient of 2026 is 000001, etc.
- Clinicians should NEVER have to invent an MRN by hand, so this is generated server-side.

CONCURRENCY SAFETY
------------------
Two requests could try to grab the "next" sequence at the same moment. We defend against that with
two layers working together:
  1. generate_unique_mrn() picks a candidate that is not currently present in the table.
  2. The database column `patients.medical_record_number` has a UNIQUE constraint, so even if two
     concurrent inserts somehow pick the same value, exactly one wins and the other raises an
     IntegrityError. The caller is expected to catch that and retry (see create_patient /
     the registration flow), which will then compute a fresh candidate.
This "optimistic generate + unique-constraint catch + retry" pattern is simple and robust.
"""

from datetime import datetime
from sqlalchemy.orm import Session

from app.models import Patient


def _year_prefix(year: int) -> str:
    """Return the MRN prefix for a given year, e.g. 'MRN-2026-'."""
    return f"MRN-{year}-"


def generate_unique_mrn(db: Session, max_attempts: int = 100) -> str:
    """
    Generate a unique MRN for the current year.

    HOW THE SEQUENCE IS DERIVED
    ---------------------------
    We count how many patients already exist for this year's prefix, then propose the next number.
    We then verify the candidate is not already taken (defensive check) before returning it. If a
    candidate is taken (e.g. because a manually supplied MRN happened to use the same number, or a
    concurrent insert just landed), we increment and try again.

    NOTE: This returns a value that is free *at query time*. The caller must still perform the
    INSERT inside a try/except on IntegrityError and call this again on collision, because another
    transaction can commit the same value between our check and the caller's commit.
    """
    year = datetime.utcnow().year
    prefix = _year_prefix(year)

    # Count existing patients for this year as the baseline for the next sequence number.
    # Using a LIKE on the year prefix keeps the count scoped to the current year only.
    base_count = (
        db.query(Patient)
        .filter(Patient.medical_record_number.like(prefix + "%"))
        .count()
    )

    # Try successive sequence numbers until we find one that is not already present.
    for offset in range(max_attempts):
        sequence = base_count + 1 + offset
        # zero-pad the sequence to 6 digits (e.g. 123 -> "000123").
        candidate = f"{prefix}{sequence:06d}"

        already_taken = (
            db.query(Patient.id)
            .filter(Patient.medical_record_number == candidate)
            .first()
        )
        if not already_taken:
            return candidate

    # Extremely unlikely: more than `max_attempts` consecutive collisions.
    raise RuntimeError("Could not allocate a unique MRN after many attempts; please retry.")
