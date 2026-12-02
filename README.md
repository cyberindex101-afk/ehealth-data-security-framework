E-Health Data Security Framework
A privacy-preserving Electronic Health Record (EHR) platform built on homomorphic-encryption principles


1. One-paragraph summary (for a quick read)
This project is a working healthcare records system that lets doctors and nurses run analytics on a patient's blood-pressure data while that data stays encrypted — the system can calculate averages, detect hypertension risk, and find patterns without ever exposing the raw medical readings in the clear. On top of that privacy core it implements the things a real clinical system needs: secure multi-factor login, strict role-based permissions (doctor / nurse / admin / patient), automatic patient identity (medical record numbers), a patient-to-doctor assignment workflow, and a complete tamper-evident audit trail. It is organized as a 7-layer security architecture, backed by PostgreSQL, and deployed as a live web application.

2. The problem it solves
Health data is among the most sensitive data that exists, and it is heavily regulated (HIPAA, GDPR). The traditional way to analyze patient data is to decrypt it first — which creates a window where private medical information is exposed to the server, the database, and anyone who can reach them.

Homomorphic encryption changes that: it allows computation directly on encrypted data, so the server can produce useful medical insights (e.g. "is this patient's average blood pressure in the hypertensive range?") without ever decrypting the underlying readings. This project demonstrates that idea end-to-end inside a realistic, role-aware clinical application rather than as an isolated math demo.

3. What the system actually does (features)
For patients

Self-service registration with multi-factor authentication (password + one-time code).
An automatically generated Medical Record Number (MRN) issued the moment they sign up.
A personal dashboard showing their own identity and their own (read-only) health records and vitals results — and nothing belonging to anyone else.
For doctors and nurses

Secure login and a clinical dashboard scoped to the patients assigned to them.
Find a patient by MRN without being able to browse the entire patient roster (privacy by default).
A "Claim / Assign to me" workflow: when a clinician tries to work on a patient who has no doctor yet, the system offers to assign them and then completes the action automatically.
Encrypted blood-pressure analytics — enter a series of readings and receive an encrypted-computed mean, a hypertension assessment, and Fourier (frequency-pattern) analysis.
Doctors can create electronic health records; nurses can record vitals — each limited to their assigned patients.
For administrators

Oversight of the whole system: user management and a full, searchable audit log.
A Doctor Assignments console: a per-doctor table of every patient assigned to them, with click-through to each patient's full information and visit history.
The authority to assign or reassign any patient to any doctor (clinicians cannot reassign each other's patients).
Read-only clinical oversight: an admin can view any record for governance, but is deliberately blocked from entering clinical data.
4. The 7-layer security architecture
The system is organized into seven cooperating layers, each with a clear responsibility:

Layer	Responsibility	How it's implemented
1. User Layer	Role-specific dashboards	Separate UI experiences for doctor, nurse, admin, patient
2. Application Layer	API + web interface	FastAPI REST endpoints and a multi-page HTML/JS front end
3. Authentication & Access Control	Who you are, what you may do	JWT sessions + one-time-password MFA + role-based access control
4. Homomorphic Encryption	Compute on encrypted data	Encryption engine with CKKS detection and a Paillier-based fallback
5. Cloud Storage	Durable, structured persistence	PostgreSQL for users, patients, records, encrypted vitals, keys, audit
6. Secure Processing	Analytics without decryption	Encrypted mean, hypertension check, Fourier analysis, noise refresh
7. Audit & Monitoring	Accountability	Centralized audit trail of authentication and data actions
5. How the privacy / encryption part works
The encryption engine is designed to use CKKS homomorphic encryption (via Microsoft SEAL / TenSEAL) when available, and otherwise falls back to a guaranteed-operational Paillier scheme so the system always runs. The secure-processing pipeline for blood pressure demonstrates the full homomorphic lifecycle:

Encrypt the patient's blood-pressure series.
Bootstrapping — refresh the ciphertext when accumulated "noise" from repeated computation grows past a threshold, so further operations remain valid. (Bootstrapping is the technique that makes unlimited computation on encrypted data possible.)
Compute the mean on the encrypted data.
Hypertension detection — flag risk when the mean systolic reading is high (clinical threshold around 140 mmHg).
Fourier / Discrete Fourier Transform (DFT) — analyze the readings in the frequency domain to surface periodic patterns and anomalies.
This mirrors the methodology specified in the project's governing research document (Chapters 3 & 4), specifically its sections on bootstrapping and Fourier transformation applied to encrypted blood-pressure data.

Engineering honesty: the fallback path is clearly documented as a CKKS-like simulation, because Paillier is additively homomorphic rather than fully homomorphic. The point demonstrated is the complete secure-processing workflow and lifecycle, with a clean upgrade path to full CKKS.

6. Identity and access model (a core engineering theme)
A lot of the real engineering value in this project is in getting identity and permissions right, because that is where healthcare systems leak data.

Two identifiers per patient

An internal numeric Patient ID (database key used by forms).
A human-facing Medical Record Number auto-generated as MRN-{YEAR}-{000001} — unique even under simultaneous sign-ups, so clinicians never invent or mistype one.
Automatic linkage — when someone registers as a patient, the system immediately creates their clinical record, issues the MRN, and links it to their login, so a new patient can see their own data from first login.

Role-based access control ("Option A" model) — enforced on both the backend (every protected endpoint checks the caller's role and assignment) and the frontend (sections a role may not use are removed from the page, not merely hidden):

**Capability	Patient	Nurse	Doctor	Admin**
See only their own data	✅	—	—	—

View assigned patients	—	✅	✅	—

Record vitals	—	✅	✅	❌

Create EHR records	—	❌	✅	❌

Claim an unassigned patient	—	✅	✅	—

Assign / reassign any patient	—	—	—	✅

View all patients & visit history	—	—	—	✅ (read-only)

User management & audit logs	—	—	—	✅


The guiding principle is least privilege: a doctor cannot browse the full patient list, cannot touch patients assigned to another doctor, and an admin can oversee everything but cannot fabricate clinical data.

7. Technology stack
Backend: Python, FastAPI, SQLAlchemy ORM, Uvicorn (ASGI)
Database: PostgreSQL
Security: JWT (PyJWT), one-time-password MFA (pyotp / TOTP), password hashing (passlib + bcrypt)
Cryptography: TenSEAL/CKKS (detected) with a Paillier homomorphic fallback (phe), NumPy for numeric/Fourier work
Frontend: Server-rendered HTML (Jinja2) with vanilla JavaScript, multi-page auth flow (register → MFA setup via QR → login → OTP → dashboard)
Deployment: systemd-managed service behind nginx, served over HTTPS on a public hostname
Quality: dedicated automated test suites for RBAC, identity, and the assignment workflow
8. Engineering decisions worth highlighting (for technical reviewers)
Defense in depth — access control is enforced in the API layer (authoritative) and reflected in the UI (clean per-role experience). The UI never decides security on its own.
Graceful cryptographic degradation — the system prefers full CKKS but guarantees it still runs with a documented fallback, rather than failing when a heavy native dependency is unavailable.
Concurrency-safe identifier generation — MRNs are generated with a uniqueness retry loop around a database UNIQUE constraint, so two simultaneous registrations cannot collide.
Idempotent, zero-downtime migrations — schema changes run on startup using IF NOT EXISTS guards and safe backfills, so deployments never break an existing database.
Tamper-evident auditing — authentication and data actions are written to a central audit log, satisfying the HIPAA/GDPR-style accountability requirement.
Educational code quality — every module is heavily commented explaining what and why, making the codebase readable and maintainable.
9. Testing & verification
The project ships with automated test suites that are run against the live system:

RBAC suite — verifies every role can do exactly what it should and nothing more.
Identity suite — verifies auto-MRN issuance, patient self-profile access, and MRN lookup rules.
Assignment suite — verifies doctor self-claim, rejection of cross-doctor claims, admin reassignment with role validation, and admin read-only oversight.
All suites pass, and the deployed application is health-checked and verified end-to-end (registration, login with MFA, role dashboards, encrypted analytics, assignment flow).

Secrets & configuration
No passwords or signing keys are stored in this repository. Configure them through environment variables:

EHEALTH_JWT_SECRET — required in production. A long random value used to sign session tokens (generate with: python -c "import secrets; print(secrets.token_urlsafe(48))"). If unset, the app uses a random temporary secret and all sessions end on restart.
EHEALTH_DATABASE_URL — database connection string.
EHEALTH_ADMIN_PASSWORD — optional, read by scripts/init_db.py when creating the first admin account (minimum 12 characters). If unset, a strong random password is generated and printed once; save it immediately.
The test suites create throwaway accounts with random passwords. The admin checks in the RBAC and assignment suites need EHEALTH_ADMIN_PASSWORD set to the admin account's password.

10. What this project demonstrates (skills summary)
Applied privacy-preserving cryptography (homomorphic encryption, bootstrapping, encrypted signal analysis) in a real application context.
Secure backend engineering with FastAPI and PostgreSQL: authentication, MFA, RBAC, auditing.
Security architecture thinking: layered design, least-privilege access, defense in depth.
Full-stack delivery: database → API → multi-page web UI → live deployment.
Production discipline: automated tests, safe migrations, systemd/nginx deployment, honest documentation of trade-offs.
