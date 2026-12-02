"""Ad-hoc RBAC verification for Option A. Run with PYTHONPATH=/home/ubuntu/ehealth."""
import json, os, secrets, time, urllib.request, urllib.error
import pyotp

BASE = "http://127.0.0.1:8000"

# Throwaway accounts get a fresh random password each run (nothing guessable left behind).
TEST_PASSWORD = secrets.token_urlsafe(16)
# Admin checks run only when the real admin password is supplied via the environment.
ADMIN_PASSWORD = os.getenv("EHEALTH_ADMIN_PASSWORD")


def call(path, method="GET", token=None, body=None):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read().decode() or "{}")
        except Exception:
            payload = {}
        return e.code, payload


def onboard(username, role):
    """register -> login -> verify-otp; returns access_token."""
    s, reg = call("/api/auth/register", "POST",
                  body={"username": username, "full_name": f"{role} user", "password": TEST_PASSWORD, "role": role})
    assert s == 200, (s, reg)
    secret = reg["otp_secret"]
    s, lg = call("/api/auth/login", "POST", body={"username": username, "password": TEST_PASSWORD})
    assert s == 200, (s, lg)
    otp = pyotp.TOTP(secret).now()
    s, vr = call("/api/auth/verify-otp", "POST", body={"temp_token": lg["temp_token"], "otp_code": otp})
    assert s == 200, (s, vr)
    # Return the full register payload so callers can read user_id AND the auto-created patient_id.
    return vr["access_token"], reg


results = []
ts = str(int(time.time()))
doc_tok, doc_reg = onboard(f"doc_{ts}", "doctor")
nur_tok, nur_reg = onboard(f"nur_{ts}", "nurse")
pat_tok, pat_reg = onboard(f"pat_{ts}", "patient")
doc_id = doc_reg["user_id"]
pat_uid = pat_reg["user_id"]

# A patient now gets a Patient record auto-created at registration (linked to their user account).
# We use THAT record (no second record is created — the product rejects duplicate links with 409).
patient_id = pat_reg["patient_id"]
assert patient_id, ("patient should have an auto-created record", pat_reg)

# Assign the doctor to the patient's own record via the DB, so the doctor may act clinically.
# (This simulates an administrative assignment step; there is no public assignment endpoint yet.)
from app.database import SessionLocal as _SL
from app.models import Patient as _P
_db = _SL()
_p = _db.query(_P).filter(_P.id == patient_id).first()
_p.assigned_doctor_id = doc_id
_db.commit()
_db.close()

ehr_body = {"patient_id": patient_id, "diagnosis": "Dx", "treatment_plan": "Plan", "notes": "N"}

# ---- Required assertions ----
s, _ = call("/api/patients/ehr", "POST", token=pat_tok, body=ehr_body)
results.append(("patient POST /api/patients/ehr -> 403", s, s == 403))

s, _ = call("/api/patients/ehr", "POST", token=nur_tok, body=ehr_body)
results.append(("nurse POST /api/patients/ehr -> 403", s, s == 403))

s, r = call("/api/patients/ehr", "POST", token=doc_tok, body=ehr_body)
results.append(("doctor POST /api/patients/ehr -> success(200)", s, s == 200))

s, _ = call("/api/patients/", "GET", token=pat_tok)
results.append(("patient GET /api/patients/ -> 403", s, s == 403))

s, r = call("/api/patients/me/ehr", "GET", token=pat_tok)
ok = s == 200 and isinstance(r, list) and len(r) >= 1
results.append(("patient GET /api/patients/me/ehr -> works(200, has records)", s, ok))

# ---- Extra coverage ----
s, r = call("/api/patients/me/vitals", "GET", token=pat_tok)
results.append(("patient GET /api/patients/me/vitals -> 200", s, s == 200))

# Nurse uploads vitals for the same patient -> assign nurse first via doctor? nurse not assigned -> 403 expected.
vit_body = {"patient_id": patient_id, "systolic_series": [120, 130, 145], "diastolic_series": [80, 85, 90]}
s, _ = call("/api/vitals/upload", "POST", token=nur_tok, body=vit_body)
results.append(("nurse (unassigned) POST /api/vitals/upload -> 403", s, s == 403))

# Doctor (assigned) uploads vitals -> success
s, r = call("/api/vitals/upload", "POST", token=doc_tok, body=vit_body)
results.append(("doctor (assigned) POST /api/vitals/upload -> 200", s, s == 200))

# Admin seed login for admin-side checks.
try:
    import os
    from app.database import SessionLocal
    from app.models import User
    db = SessionLocal()
    admin = db.query(User).filter(User.username == "admin").first()
    admin_secret = admin.otp_secret if admin else None
    db.close()
except Exception as e:
    admin_secret = None
    print("admin lookup failed:", e)

if admin_secret and not ADMIN_PASSWORD:
    print("Skipping admin checks: set EHEALTH_ADMIN_PASSWORD to run them.")

if admin_secret and ADMIN_PASSWORD:
    s, lg = call("/api/auth/login", "POST", body={"username": "admin", "password": ADMIN_PASSWORD})
    if s == 200:
        otp = pyotp.TOTP(admin_secret).now()
        s, vr = call("/api/auth/verify-otp", "POST", body={"temp_token": lg["temp_token"], "otp_code": otp})
        if s == 200:
            adm_tok = vr["access_token"]
            s, _ = call("/api/patients/ehr", "POST", token=adm_tok, body=ehr_body)
            results.append(("admin POST /api/patients/ehr -> 403", s, s == 403))
            s, _ = call("/api/vitals/upload", "POST", token=adm_tok, body=vit_body)
            results.append(("admin POST /api/vitals/upload -> 403", s, s == 403))
            s, _ = call(f"/api/patients/{patient_id}/ehr", "GET", token=adm_tok)
            results.append(("admin GET /api/patients/{id}/ehr -> 200 (read-only oversight)", s, s == 200))
            s, _ = call(f"/api/vitals/patient/{patient_id}", "GET", token=adm_tok)
            results.append(("admin GET /api/vitals/patient/{id} -> 200 (read-only oversight)", s, s == 200))
            s, r = call("/api/patients/", "GET", token=adm_tok)
            results.append(("admin GET /api/patients/ -> 200(all)", s, s == 200))
            s, r = call("/api/users/", "GET", token=adm_tok)
            results.append(("admin GET /api/users/ -> 200", s, s == 200))
            s, r = call("/api/audit/", "GET", token=adm_tok)
            results.append(("admin GET /api/audit/ -> 200", s, s == 200))
        else:
            print("admin otp failed", s, vr)
    else:
        print("admin login failed", s, lg)

print("\n==== RBAC TEST RESULTS ====")
allpass = True
for name, status, ok in results:
    allpass = allpass and ok
    print(f"[{'PASS' if ok else 'FAIL'}] {name}  (got {status})")
print("===========================")
print("ALL PASS" if allpass else "SOME FAILED")
