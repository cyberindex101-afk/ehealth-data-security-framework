# E-Health Data Security Framework

[![tests](https://github.com/cyberindex101-afk/ehealth-data-security-framework/actions/workflows/tests.yml/badge.svg)](https://github.com/cyberindex101-afk/ehealth-data-security-framework/actions/workflows/tests.yml)

An electronic health record (EHR) backend built with FastAPI and PostgreSQL. It has multi-factor login, role-based access for patients, nurses, doctors and admins, and Paillier homomorphic encryption for blood-pressure analytics.

## What the app does

Clinics keep some of the most sensitive data there is: diagnoses, treatment plans and vital signs. This app is a patient records system built around protecting that data. Everyone signs in with a password and a code from their phone. Each person sees only the records their role allows. Blood-pressure readings are encrypted before they are saved.

A typical day in the app:

1. **A patient signs up** on the website and scans a QR code with an authenticator app such as Google Authenticator. They are given a medical record number straight away.
2. **An administrator sets up the care team.** They create the doctor and nurse accounts and assign patients to them.
3. **A nurse records blood pressure.** They enter a series of readings for one of their patients. The app encrypts the readings and works out the average and any repeating patterns from the encrypted values. It flags the patient if the average is 140 mmHg or higher, the usual threshold for high blood pressure.
4. **A doctor writes the clinical notes:** diagnosis, treatment plan and notes, only for patients assigned to them.
5. **The patient checks their results.** They see their own records and blood-pressure results, and nothing about anyone else.
6. **The administrator reviews activity.** Every login, record view and change goes into an audit log, and they can see each doctor's patient list. Administrators can read records but cannot write clinical data.

## What it demonstrates

- **Authentication:** passwords hashed with bcrypt, a second factor using authenticator codes, account lockout and protection against reused codes.
- **Authorization:** every endpoint checks the user's role and whether they are assigned to the patient, and the tests check what each role can and cannot do.
- **Applied cryptography:** homomorphic encryption with Paillier, which lets the server calculate on encrypted readings without decrypting them one by one.
- **Backend engineering:** a REST API, a relational data model, schema migrations that work on PostgreSQL and SQLite, and a multi-page web front end.
- **Quality:** 66 automated tests, run on every push by GitHub Actions against PostgreSQL.

## Features

- **Accounts:** patients register themselves and get a medical record number (`MRN-2026-000001`) automatically. Doctor and nurse accounts are created by an admin.
- **Login:** password plus a TOTP code from an authenticator app. Five failed attempts lock the account for 15 minutes, and a code can only be used once.
- **Access control:** checked on every API endpoint. The dashboard only shows the sections a role may use.
- **Encrypted vitals:** blood-pressure readings are encrypted before they are stored. The mean and a discrete Fourier transform are computed on the ciphertexts.
- **Audit log:** logins, record views and changes are recorded, and admins can read the log.
- **Patient assignment:** doctors and nurses can claim unassigned patients. Admins can assign or reassign any patient.

| Capability | Patient | Nurse | Doctor | Admin |
|---|---|---|---|---|
| See only their own data | Yes | — | — | — |
| View assigned patients | — | Yes | Yes | — |
| Record vitals | — | Yes | Yes | No |
| Create EHR records | — | No | Yes | No |
| Claim an unassigned patient | — | Yes | Yes | — |
| Assign / reassign any patient | — | — | — | Yes |
| View all patients & visit history | — | — | — | Yes (read-only) |
| User management & audit logs | — | — | — | Yes |

## How the encryption works

Readings are encrypted with Paillier (2048-bit keys, using the `phe` library). Paillier can add ciphertexts together and multiply them by plain numbers. That is enough to compute the mean and the Fourier components without decrypting the individual readings.

When an authorised user views a result, the server decrypts it and compares the mean systolic value with the 140 mmHg hypertension threshold. The database stores only ciphertexts. The private key is kept in a file outside the database, set by `EHEALTH_HE_KEY_FILE`.

## Running locally

Requires Python 3.12 or later. PostgreSQL is optional: without `EHEALTH_DATABASE_URL` the app uses a local SQLite file.

```bash
git clone https://github.com/cyberindex101-afk/ehealth-data-security-framework.git
cd ehealth-data-security-framework
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # then set EHEALTH_JWT_SECRET and the database URL
python scripts/init_db.py       # creates the admin account and prints its OTP secret
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 to register, or go to `/login`. The interactive API docs are at `/docs`.

Generate a JWT secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

| Variable | Purpose |
|---|---|
| `EHEALTH_JWT_SECRET` | Signs session tokens |
| `EHEALTH_DATABASE_URL` | Database connection string |
| `EHEALTH_HE_KEY_FILE` | Path of the encryption key file, created on first use |
| `EHEALTH_ADMIN_PASSWORD` | Password for the first admin account (`init_db.py` generates one if unset) |
| `EHEALTH_JWT_ACCESS_MINUTES` / `EHEALTH_JWT_MFA_MINUTES` | Token lifetimes |
| `EHEALTH_LOGIN_MAX_FAILURES` / `EHEALTH_LOGIN_LOCKOUT_MINUTES` | Lockout settings |

## Running tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The tests use a temporary SQLite database. To run them against PostgreSQL, set `EHEALTH_TEST_DATABASE_URL`. GitHub Actions runs the same suite against PostgreSQL 16 on every push.

## API examples

Register a patient:

```bash
curl -X POST http://127.0.0.1:8000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username": "jane", "full_name": "Jane Doe", "password": "a-long-password-123"}'
```

```json
{
  "message": "Registration successful. Configure OTP in your authenticator app.",
  "user_id": 1,
  "otp_secret": "WX2SOXUN45SLP4SIRYP6K2DAFJN7F6XH",
  "otp_provisioning_uri": "otpauth://totp/EHealthFramework:jane?secret=WX2SOXUN45SLP4SIRYP6K2DAFJN7F6XH&issuer=EHealthFramework",
  "patient_id": 1,
  "medical_record_number": "MRN-2026-000001"
}
```

Log in with the password, then with the authenticator code:

```bash
curl -X POST http://127.0.0.1:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jane", "password": "a-long-password-123"}'
# {"message": "Password validated. Submit OTP to complete MFA.", "temp_token": "eyJ...", "otp_required": true}

curl -X POST http://127.0.0.1:8000/api/auth/verify-otp \
  -H "Content-Type: application/json" \
  -d '{"temp_token": "eyJ...", "otp_code": "123456"}'
# {"access_token": "eyJ...", "token_type": "bearer", "role": "patient", "username": "jane"}
```

Create a doctor account (admin token):

```bash
curl -X POST http://127.0.0.1:8000/api/users/ \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username": "dr.smith", "full_name": "Dr Smith", "role": "doctor", "password": "a-long-password-123"}'
```

Upload readings for an assigned patient (doctor or nurse token):

```bash
curl -X POST http://127.0.0.1:8000/api/vitals/upload \
  -H "Authorization: Bearer $DOCTOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"patient_id": 1, "systolic_series": [128, 135, 142, 150, 147, 139], "diastolic_series": [82, 86, 90, 95, 92, 88]}'
```

```json
{
  "message": "Encrypted vitals stored and analytics completed",
  "vital_id": 1,
  "encrypted_result": {
    "engine_mode": "paillier_ckks_simulation",
    "mean_encrypted": {"mean_cipher": {"ciphertext": "2815342028028903097639...", "exponent": -18}}
  },
  "decrypted_result": {
    "mean_systolic": 140.17,
    "hypertension_assessment": {"systolic_threshold": 140.0, "mean_systolic": 140.17, "is_hypertensive": true},
    "fourier_top_components": [{"k": 0, "real": 841.0, "imag": 0.0, "magnitude": 841.0}]
  }
}
```

| Status | Meaning |
|---|---|
| 401 | Missing, invalid or expired token, or wrong password/code |
| 403 | Your role or assignment does not allow this action |
| 404 | Patient or record not found |
| 409 | Username or MRN already exists, or patient already assigned |
| 422 | Invalid request body (for example a password under 12 characters) |
| 429 | Account temporarily locked after repeated failed logins |

## Project layout

```
app/            FastAPI application: routers, models, security, encryption engine
templates/      HTML pages (register, login, OTP, dashboard)
static/         Front-end JavaScript and CSS
scripts/        init_db.py: creates tables and the first admin account
tests/          pytest suite
deploy/         systemd unit and nginx config
```

## Tech stack

Python, FastAPI, SQLAlchemy, PostgreSQL, PyJWT, pyotp, passlib/bcrypt, phe (Paillier), NumPy, Jinja2 and vanilla JavaScript.
