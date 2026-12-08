import pytest

from tests.conftest import assign, auth, register_patient, staff

VITALS = {"systolic_series": [120, 130, 145], "diastolic_series": [80, 85, 90]}


@pytest.fixture
def care_team(client):
    patient_token, reg = register_patient(client)
    doctor = staff(client, "doctor")
    nurse = staff(client, "nurse")
    admin = staff(client, "admin")
    assign(reg["patient_id"], doctor_id=doctor["id"])
    return {
        "patient_id": reg["patient_id"],
        "patient": patient_token,
        "doctor": doctor["token"],
        "nurse": nurse["token"],
        "admin": admin["token"],
    }


def ehr_body(patient_id):
    return {"patient_id": patient_id, "diagnosis": "Dx", "treatment_plan": "Plan", "notes": "N"}


@pytest.mark.parametrize("role, expected", [("patient", 403), ("nurse", 403), ("admin", 403), ("doctor", 200)])
def test_create_ehr(client, care_team, role, expected):
    response = client.post("/api/patients/ehr", headers=auth(care_team[role]), json=ehr_body(care_team["patient_id"]))
    assert response.status_code == expected


@pytest.mark.parametrize("role, expected", [("patient", 403), ("nurse", 403), ("admin", 403), ("doctor", 200)])
def test_upload_vitals(client, care_team, role, expected):
    response = client.post(
        "/api/vitals/upload",
        headers=auth(care_team[role]),
        json={"patient_id": care_team["patient_id"], **VITALS},
    )
    assert response.status_code == expected


def test_patient_cannot_list_patients(client, care_team):
    assert client.get("/api/patients/", headers=auth(care_team["patient"])).status_code == 403


def test_patient_reads_own_records(client, care_team):
    client.post("/api/patients/ehr", headers=auth(care_team["doctor"]), json=ehr_body(care_team["patient_id"]))
    response = client.get("/api/patients/me/ehr", headers=auth(care_team["patient"]))
    assert response.status_code == 200
    assert len(response.json()) >= 1
    assert client.get("/api/patients/me/vitals", headers=auth(care_team["patient"])).status_code == 200


def test_patient_cannot_read_another_patients_records(client, care_team):
    other_token, other = register_patient(client)
    response = client.get(f"/api/patients/{care_team['patient_id']}/ehr", headers=auth(other_token))
    assert response.status_code == 403
    response = client.get(f"/api/vitals/patient/{care_team['patient_id']}", headers=auth(other_token))
    assert response.status_code == 403


def test_unassigned_doctor_cannot_read_patient(client, care_team):
    outsider = staff(client, "doctor")
    assert client.get(f"/api/patients/{care_team['patient_id']}/ehr", headers=auth(outsider["token"])).status_code == 403
    assert client.get(f"/api/vitals/patient/{care_team['patient_id']}", headers=auth(outsider["token"])).status_code == 403


@pytest.mark.parametrize(
    "path",
    ["/api/patients/", "/api/users/", "/api/audit/", "/api/admin/assignments"],
)
def test_admin_oversight_reads(client, care_team, path):
    assert client.get(path, headers=auth(care_team["admin"])).status_code == 200


def test_admin_reads_any_patient_history(client, care_team):
    pid = care_team["patient_id"]
    assert client.get(f"/api/patients/{pid}/ehr", headers=auth(care_team["admin"])).status_code == 200
    assert client.get(f"/api/vitals/patient/{pid}", headers=auth(care_team["admin"])).status_code == 200


@pytest.mark.parametrize("role", ["patient", "nurse", "doctor"])
@pytest.mark.parametrize("path", ["/api/users/", "/api/audit/", "/api/admin/assignments"])
def test_admin_only_endpoints(client, care_team, role, path):
    assert client.get(path, headers=auth(care_team[role])).status_code == 403


def test_unauthenticated_requests_rejected(client):
    for path in ["/api/patients/", "/api/users/", "/api/audit/", "/api/auth/me"]:
        assert client.get(path).status_code == 401
