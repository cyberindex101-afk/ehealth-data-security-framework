from tests.conftest import auth, register_patient, staff


def test_patient_profile_shows_own_identity(client):
    token, reg = register_patient(client, "Alice Example")
    response = client.get("/api/patients/me/profile", headers=auth(token))
    assert response.status_code == 200
    body = response.json()
    assert body["patient_id"] == reg["patient_id"]
    assert body["medical_record_number"] == reg["medical_record_number"]
    assert body["full_name"] == "Alice Example"


def test_clinician_mrn_lookup_returns_identity_only(client):
    _, reg = register_patient(client)
    doctor = staff(client, "doctor")
    response = client.get(f"/api/patients/lookup?mrn={reg['medical_record_number']}", headers=auth(doctor["token"]))
    assert response.status_code == 200
    body = response.json()
    assert body["patient_id"] == reg["patient_id"]
    assert set(body) == {"patient_id", "medical_record_number", "full_name"}


def test_patient_cannot_use_mrn_lookup(client):
    token, reg = register_patient(client)
    response = client.get(f"/api/patients/lookup?mrn={reg['medical_record_number']}", headers=auth(token))
    assert response.status_code == 403


def test_unknown_mrn_returns_404(client):
    doctor = staff(client, "doctor")
    response = client.get("/api/patients/lookup?mrn=MRN-9999-999999", headers=auth(doctor["token"]))
    assert response.status_code == 404


def test_doctor_creates_patient_with_generated_mrn(client):
    doctor = staff(client, "doctor")
    response = client.post(
        "/api/patients/",
        headers=auth(doctor["token"]),
        json={"full_name": "Carol Manual", "date_of_birth": "1988-02-02", "sex": "Female"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["medical_record_number"].startswith("MRN-")
    assert body["full_name"] == "Carol Manual"
