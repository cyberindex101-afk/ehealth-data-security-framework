"""Verify MRN auto-generation, patient auto-link on register, and MRN lookup."""
import json, secrets, time, urllib.request, urllib.error
import pyotp

BASE = "http://127.0.0.1:8000"

# Throwaway accounts get a fresh random password each run (nothing guessable left behind).
TEST_PASSWORD = secrets.token_urlsafe(16)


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


def onboard(username, role, full_name):
    s, reg = call("/api/auth/register", "POST",
                  body={"username": username, "full_name": full_name, "password": TEST_PASSWORD, "role": role})
    assert s == 200, (s, reg)
    secret = reg["otp_secret"]
    s, lg = call("/api/auth/login", "POST", body={"username": username, "password": TEST_PASSWORD})
    otp = pyotp.TOTP(secret).now()
    s, vr = call("/api/auth/verify-otp", "POST", body={"temp_token": lg["temp_token"], "otp_code": otp})
    assert s == 200, (s, vr)
    return vr["access_token"], reg


ts = str(int(time.time()))
results = []

# 1) Patient self-registration must auto-create a Patient with an MRN.
pat_tok, reg = onboard(f"pat_{ts}", "patient", "Alice Example")
auto_mrn = reg.get("medical_record_number")
auto_pid = reg.get("patient_id")
results.append(("register patient -> returns patient_id", auto_pid, auto_pid is not None))
results.append(("register patient -> returns MRN MRN-YYYY-######",
                auto_mrn, bool(auto_mrn) and auto_mrn.startswith("MRN-") and len(auto_mrn.split("-")) == 3))

# 2) Patient can see own profile with id + MRN + name.
s, prof = call("/api/patients/me/profile", token=pat_tok)
ok = s == 200 and prof.get("patient_id") == auto_pid and prof.get("medical_record_number") == auto_mrn and prof.get("full_name") == "Alice Example"
results.append(("patient GET /api/patients/me/profile", (s, prof), ok))

# 3) Doctor can look up the patient by MRN (identity only, no clinical data).
doc_tok, _ = onboard(f"doc_{ts}", "doctor", "Dr Bob")
s, found = call(f"/api/patients/lookup?mrn={auto_mrn}", token=doc_tok)
ok = s == 200 and found.get("patient_id") == auto_pid and "diagnosis" not in found
results.append(("doctor GET /api/patients/lookup?mrn=", (s, found), ok))

# 4) Patient must NOT be allowed to use lookup.
s, _ = call(f"/api/patients/lookup?mrn={auto_mrn}", token=pat_tok)
results.append(("patient GET /api/patients/lookup -> 403", s, s == 403))

# 5) Doctor creates a patient WITHOUT an MRN -> server auto-generates one.
s, created = call("/api/patients/", "POST", token=doc_tok,
                  body={"full_name": "Carol Manual", "date_of_birth": "1988-02-02", "sex": "Female"})
ok = s == 200 and created.get("medical_record_number", "").startswith("MRN-") and created.get("full_name") == "Carol Manual"
results.append(("doctor POST /api/patients/ (no MRN) -> auto MRN + name", (s, created), ok))

# 6) Non-existent MRN -> 404.
s, _ = call("/api/patients/lookup?mrn=MRN-9999-999999", token=doc_tok)
results.append(("doctor lookup unknown MRN -> 404", s, s == 404))

print("\n==== IDENTITY TEST RESULTS ====")
allpass = True
for name, got, ok in results:
    allpass = allpass and ok
    print(f"[{'PASS' if ok else 'FAIL'}] {name}  (got {got})")
print("================================")
print("ALL PASS" if allpass else "SOME FAILED")
