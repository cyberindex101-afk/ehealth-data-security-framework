import os
import secrets
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="ehealth-tests-"))
os.environ["EHEALTH_DATABASE_URL"] = os.getenv("EHEALTH_TEST_DATABASE_URL") or f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["EHEALTH_HE_KEY_FILE"] = str(_TMP / "he_key.json")
os.environ["EHEALTH_JWT_SECRET"] = secrets.token_urlsafe(48)

import pyotp
import pytest
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import User, Patient
from app.security import hash_password, generate_otp_secret

PASSWORD = "correct-horse-battery"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def unique(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def make_user(role, full_name=None):
    session = SessionLocal()
    try:
        user = User(
            username=unique(role),
            full_name=full_name or f"{role} user",
            role=role,
            password_hash=hash_password(PASSWORD),
            otp_secret=generate_otp_secret(),
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return {"id": user.id, "username": user.username, "otp_secret": user.otp_secret}
    finally:
        session.close()


def next_otp(username, secret):
    session = SessionLocal()
    try:
        last = session.query(User.last_otp_step).filter(User.username == username).scalar()
    finally:
        session.close()
    totp = pyotp.TOTP(secret)
    step = totp.timecode(datetime.now(timezone.utc))
    if last is not None and step <= last:
        step = last + 1
    return totp.generate_otp(step)


def login(client, username, secret, password=PASSWORD):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    temp_token = response.json()["temp_token"]
    response = client.post(
        "/api/auth/verify-otp",
        json={"temp_token": temp_token, "otp_code": next_otp(username, secret)},
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def register_patient(client, full_name="Pat Example"):
    username = unique("patient")
    response = client.post(
        "/api/auth/register",
        json={"username": username, "full_name": full_name, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    token = login(client, username, body["otp_secret"])
    return token, body


def staff(client, role):
    user = make_user(role)
    user["token"] = login(client, user["username"], user["otp_secret"])
    return user


def assign(patient_id, doctor_id=None, nurse_id=None):
    session = SessionLocal()
    try:
        patient = session.get(Patient, patient_id)
        if doctor_id is not None:
            patient.assigned_doctor_id = doctor_id
        if nurse_id is not None:
            patient.assigned_nurse_id = nurse_id
        session.commit()
    finally:
        session.close()
