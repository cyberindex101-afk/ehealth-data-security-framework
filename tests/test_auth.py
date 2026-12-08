import pyotp
import pytest

from app.models import User
from tests.conftest import PASSWORD, auth, login, make_user, next_otp, register_patient, staff, unique


def test_patient_registration_issues_mrn_and_logs_in(client):
    token, body = register_patient(client, "Alice Example")
    assert body["patient_id"]
    assert body["medical_record_number"].startswith("MRN-")
    response = client.get("/api/auth/me", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["role"] == "patient"


@pytest.mark.parametrize("role", ["doctor", "nurse", "admin", "Admin "])
def test_staff_roles_cannot_self_register(client, role):
    response = client.post(
        "/api/auth/register",
        json={"username": unique("x"), "full_name": "X", "password": PASSWORD, "role": role},
    )
    assert response.status_code == 403


@pytest.mark.parametrize("password", ["short", "x" * 73])
def test_password_policy(client, password):
    response = client.post(
        "/api/auth/register",
        json={"username": unique("x"), "full_name": "X", "password": password},
    )
    assert response.status_code == 422


def test_duplicate_username_rejected(client):
    username = unique("dup")
    body = {"username": username, "full_name": "X", "password": PASSWORD}
    assert client.post("/api/auth/register", json=body).status_code == 200
    assert client.post("/api/auth/register", json=body).status_code == 409


def test_mfa_temp_token_cannot_access_api(client):
    user = make_user("doctor")
    response = client.post("/api/auth/login", json={"username": user["username"], "password": PASSWORD})
    temp_token = response.json()["temp_token"]
    assert client.get("/api/auth/me", headers=auth(temp_token)).status_code == 401


def test_invalid_token_error_is_generic(client):
    response = client.get("/api/auth/me", headers=auth("not-a-token"))
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid or expired token"


def test_otp_code_cannot_be_reused(client):
    user = make_user("nurse")
    code = next_otp(user["username"], user["otp_secret"])
    for expected in (200, 401):
        temp = client.post("/api/auth/login", json={"username": user["username"], "password": PASSWORD}).json()["temp_token"]
        response = client.post("/api/auth/verify-otp", json={"temp_token": temp, "otp_code": code})
        assert response.status_code == expected


def test_repeated_wrong_passwords_lock_account(client, db):
    user = make_user("doctor")
    for _ in range(5):
        response = client.post("/api/auth/login", json={"username": user["username"], "password": "wrong-password-123"})
        assert response.status_code == 401
    response = client.post("/api/auth/login", json={"username": user["username"], "password": PASSWORD})
    assert response.status_code == 429
    assert db.query(User).filter(User.username == user["username"]).one().locked_until is not None


def test_repeated_wrong_otp_codes_lock_account(client):
    user = make_user("doctor")
    temp = client.post("/api/auth/login", json={"username": user["username"], "password": PASSWORD}).json()["temp_token"]
    for _ in range(5):
        response = client.post("/api/auth/verify-otp", json={"temp_token": temp, "otp_code": "000000"})
        assert response.status_code in (401, 429)
    good = pyotp.TOTP(user["otp_secret"]).now()
    response = client.post("/api/auth/verify-otp", json={"temp_token": temp, "otp_code": good})
    assert response.status_code == 429


def test_successful_login_resets_failure_count(client, db):
    user = make_user("nurse")
    for _ in range(4):
        client.post("/api/auth/login", json={"username": user["username"], "password": "wrong-password-123"})
    login(client, user["username"], user["otp_secret"])
    assert db.query(User).filter(User.username == user["username"]).one().failed_login_count == 0


def test_admin_creates_staff_account_that_can_log_in(client):
    admin = staff(client, "admin")
    username = unique("drnew")
    response = client.post(
        "/api/users/",
        headers=auth(admin["token"]),
        json={"username": username, "full_name": "Dr New", "role": "doctor", "password": PASSWORD},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["role"] == "doctor"
    token = login(client, username, body["otp_secret"])
    assert client.get("/api/auth/me", headers=auth(token)).json()["role"] == "doctor"


@pytest.mark.parametrize("role", ["admin", "patient", "superuser"])
def test_admin_cannot_create_non_staff_roles(client, role):
    admin = staff(client, "admin")
    response = client.post(
        "/api/users/",
        headers=auth(admin["token"]),
        json={"username": unique("x"), "full_name": "X", "role": role, "password": PASSWORD},
    )
    assert response.status_code == 400


@pytest.mark.parametrize("role", ["doctor", "nurse"])
def test_only_admin_creates_staff(client, role):
    actor = staff(client, role)
    response = client.post(
        "/api/users/",
        headers=auth(actor["token"]),
        json={"username": unique("x"), "full_name": "X", "role": "doctor", "password": PASSWORD},
    )
    assert response.status_code == 403
    patient_token, _ = register_patient(client)
    response = client.post(
        "/api/users/",
        headers=auth(patient_token),
        json={"username": unique("x"), "full_name": "X", "role": "doctor", "password": PASSWORD},
    )
    assert response.status_code == 403
