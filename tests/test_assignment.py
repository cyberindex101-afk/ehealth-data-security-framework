from tests.conftest import auth, register_patient, staff


def test_assignment_workflow(client):
    _, reg = register_patient(client)
    pid = reg["patient_id"]
    doc_a = staff(client, "doctor")
    doc_b = staff(client, "doctor")
    nurse = staff(client, "nurse")
    admin = staff(client, "admin")
    ehr = {"patient_id": pid, "diagnosis": "Dx", "treatment_plan": "Plan", "notes": "N"}

    assert client.post("/api/patients/ehr", headers=auth(doc_a["token"]), json=ehr).status_code == 403

    response = client.post(f"/api/patients/{pid}/claim", headers=auth(doc_a["token"]))
    assert response.status_code == 200
    assert response.json()["assigned_doctor_id"] == doc_a["id"]
    assert client.post("/api/patients/ehr", headers=auth(doc_a["token"]), json=ehr).status_code == 200
    assert client.post(f"/api/patients/{pid}/claim", headers=auth(doc_a["token"])).status_code == 200

    assert client.post(f"/api/patients/{pid}/claim", headers=auth(doc_b["token"])).status_code == 409
    response = client.get(f"/api/patients/{pid}/assignment-status", headers=auth(doc_b["token"]))
    assert response.status_code == 200
    assert response.json()["claimable_by_me"] is False

    response = client.post(f"/api/patients/{pid}/assign", headers=auth(admin["token"]), json={"doctor_id": doc_b["id"]})
    assert response.status_code == 200
    assert response.json()["assigned_doctor_id"] == doc_b["id"]

    response = client.post(f"/api/patients/{pid}/assign", headers=auth(admin["token"]), json={"doctor_id": nurse["id"]})
    assert response.status_code == 400

    response = client.post(f"/api/patients/{pid}/assign", headers=auth(admin["token"]), json={"nurse_id": nurse["id"]})
    assert response.status_code == 200
    assert response.json()["assigned_nurse_id"] == nurse["id"]

    response = client.get(f"/api/admin/patients/{pid}/full", headers=auth(admin["token"]))
    assert response.status_code == 200
    body = response.json()
    assert {"identity", "ehr_records", "vitals_history"} <= set(body)
    assert len(body["ehr_records"]) >= 1


def test_clinicians_cannot_use_admin_assign(client):
    _, reg = register_patient(client)
    doctor = staff(client, "doctor")
    response = client.post(
        f"/api/patients/{reg['patient_id']}/assign",
        headers=auth(doctor["token"]),
        json={"doctor_id": doctor["id"]},
    )
    assert response.status_code == 403
