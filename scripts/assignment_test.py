"""
Assignment-workflow verification. Run with PYTHONPATH=/home/ubuntu/ehealth.

Covers (per the task requirements):
  1. Doctor claims an UNASSIGNED patient -> then an EHR save SUCCEEDS.
  2. A second doctor claiming that same (now-assigned) patient -> 409 (no self-steal).
  3. Admin assign/reassign works AND validates target roles (nurse_id into doctor slot -> 400).
  4. Admin can READ a patient's full visit history (/api/admin/patients/{id}/full).
  5. Admin is STILL BLOCKED from create_ehr and vitals upload (clinical entry).
  6. Doctor/nurse remain strict assigned-only (an unassigned doctor cannot save).
"""
import json, os, secrets, sys, time, urllib.request, urllib.error
import pyotp

BASE = "http://127.0.0.1:8000"

# Throwaway accounts get a fresh random password each run (nothing guessable left behind).
TEST_PASSWORD = secrets.token_urlsafe(16)
# This suite needs the admin account; its password is never stored in the repo.
ADMIN_PASSWORD = os.getenv("EHEALTH_ADMIN_PASSWORD")
if not ADMIN_PASSWORD:
    sys.exit("Set EHEALTH_ADMIN_PASSWORD to the admin account's password before running this test.")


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
    s, reg = call("/api/auth/register", "POST",
                  body={"username": username, "full_name": f"{role} user", "password": TEST_PASSWORD, "role": role})
    assert s == 200, (s, reg)
    s, lg = call("/api/auth/login", "POST", body={"username": username, "password": TEST_PASSWORD})
    assert s == 200, (s, lg)
    otp = pyotp.TOTP(reg["otp_secret"]).now()
    s, vr = call("/api/auth/verify-otp", "POST", body={"temp_token": lg["temp_token"], "otp_code": otp})
    assert s == 200, (s, vr)
    return vr["access_token"], reg


results = []
ts = str(int(time.time()))

# Two doctors, one nurse, one patient (auto-creates a Patient row with NO doctor assigned).
docA_tok, docA_reg = onboard(f"adoc_{ts}", "doctor")
docB_tok, docB_reg = onboard(f"bdoc_{ts}", "doctor")
nur_tok, nur_reg = onboard(f"anur_{ts}", "nurse")
pat_tok, pat_reg = onboard(f"apat_{ts}", "patient")
patient_id = pat_reg["patient_id"]
docA_id = docA_reg["user_id"]
nur_id = nur_reg["user_id"]

ehr_body = {"patient_id": patient_id, "diagnosis": "Dx", "treatment_plan": "Plan", "notes": "N"}

# 6. Unassigned doctor A cannot save EHR yet (strict assigned-only).
s, _ = call("/api/patients/ehr", "POST", token=docA_tok, body=ehr_body)
results.append(("docA (unassigned) POST ehr -> 403", s, s == 403))

# 1. Doctor A claims the unassigned patient -> success, then EHR save succeeds.
s, r = call(f"/api/patients/{patient_id}/claim", "POST", token=docA_tok)
results.append(("docA claim unassigned -> 200", s, s == 200 and r.get("assigned_doctor_id") == docA_id))
s, _ = call("/api/patients/ehr", "POST", token=docA_tok, body=ehr_body)
results.append(("docA POST ehr AFTER claim -> 200", s, s == 200))

# re-claim by same doctor is a harmless no-op success.
s, _ = call(f"/api/patients/{patient_id}/claim", "POST", token=docA_tok)
results.append(("docA re-claim (already mine) -> 200", s, s == 200))

# 2. Doctor B claiming the same patient -> 409 (no self-steal).
s, r = call(f"/api/patients/{patient_id}/claim", "POST", token=docB_tok)
results.append(("docB claim already-assigned -> 409", s, s == 409))

# assignment-status reflects the current assignment for docB (not claimable by B).
s, r = call(f"/api/patients/{patient_id}/assignment-status", "GET", token=docB_tok)
results.append(("docB assignment-status claimable_by_me False", s, s == 200 and r.get("claimable_by_me") is False))

# Admin login (seed account).
from app.database import SessionLocal
from app.models import User
db = SessionLocal()
admin = db.query(User).filter(User.username == "admin").first()
admin_secret = admin.otp_secret
db.close()
s, lg = call("/api/auth/login", "POST", body={"username": "admin", "password": ADMIN_PASSWORD})
otp = pyotp.TOTP(admin_secret).now()
s, vr = call("/api/auth/verify-otp", "POST", body={"temp_token": lg["temp_token"], "otp_code": otp})
adm_tok = vr["access_token"]

# 3. Admin reassigns the patient from docA to docB -> works.
s, r = call(f"/api/patients/{patient_id}/assign", "POST", token=adm_tok, body={"doctor_id": docB_reg["user_id"]})
results.append(("admin reassign to docB -> 200", s, s == 200 and r.get("assigned_doctor_id") == docB_reg["user_id"]))

# 3b. Role validation: putting a NURSE id into the doctor slot -> 400.
s, _ = call(f"/api/patients/{patient_id}/assign", "POST", token=adm_tok, body={"doctor_id": nur_id})
results.append(("admin assign nurse-id into doctor slot -> 400", s, s == 400))

# 3c. Admin assigns a nurse into the nurse slot -> works.
s, r = call(f"/api/patients/{patient_id}/assign", "POST", token=adm_tok, body={"nurse_id": nur_id})
results.append(("admin assign nurse -> 200", s, s == 200 and r.get("assigned_nurse_id") == nur_id))

# 4. Admin reads full visit history -> 200 with identity + ehr + vitals keys.
s, r = call(f"/api/admin/patients/{patient_id}/full", "GET", token=adm_tok)
ok = s == 200 and "identity" in r and "ehr_records" in r and "vitals_history" in r and len(r["ehr_records"]) >= 1
results.append(("admin GET patients/{id}/full -> 200 with history", s, ok))

# admin assignments roster -> 200 with doctors + unassigned_patients.
s, r = call("/api/admin/assignments", "GET", token=adm_tok)
results.append(("admin GET /api/admin/assignments -> 200", s, s == 200 and "doctors" in r and "unassigned_patients" in r))

# 5. Admin STILL blocked from clinical entry.
s, _ = call("/api/patients/ehr", "POST", token=adm_tok, body=ehr_body)
results.append(("admin POST ehr -> 403 (still blocked)", s, s == 403))
vit_body = {"patient_id": patient_id, "systolic_series": [120, 130], "diastolic_series": [80, 85]}
s, _ = call("/api/vitals/upload", "POST", token=adm_tok, body=vit_body)
results.append(("admin POST vitals upload -> 403 (still blocked)", s, s == 403))

print("\n==== ASSIGNMENT TEST RESULTS ====")
allpass = True
for name, status, ok in results:
    allpass = allpass and ok
    print(f"[{'PASS' if ok else 'FAIL'}] {name}  (got {status})")
print("=================================")
print("ALL PASS" if allpass else "SOME FAILED")
