import json
import os

import pytest
from phe import paillier
from sqlalchemy import create_engine, text

from app.database import Base
from app.he_engine import HEEngine, he_engine
from app.migrations import run_startup_migrations
from app.models import EncryptedVital, EncryptionKey
from tests.conftest import assign, auth, register_patient, staff

SYSTOLIC = [125.0, 135.0, 155.0, 165.0]
DIASTOLIC = [80.0, 85.0, 95.0, 101.0]


@pytest.fixture
def uploaded(client):
    patient_token, reg = register_patient(client)
    doctor = staff(client, "doctor")
    assign(reg["patient_id"], doctor_id=doctor["id"])
    response = client.post(
        "/api/vitals/upload",
        headers=auth(doctor["token"]),
        json={"patient_id": reg["patient_id"], "systolic_series": SYSTOLIC, "diastolic_series": DIASTOLIC},
    )
    assert response.status_code == 200
    return {"response": response.json(), "doctor": doctor, "patient": patient_token, "patient_id": reg["patient_id"]}


def test_upload_returns_correct_analytics(uploaded):
    result = uploaded["response"]["decrypted_result"]
    assert result["mean_systolic"] == pytest.approx(sum(SYSTOLIC) / len(SYSTOLIC), abs=1e-3)
    assert result["hypertension_assessment"]["is_hypertensive"] is True


def test_no_plaintext_readings_or_results_stored(uploaded, db):
    row = db.get(EncryptedVital, uploaded["response"]["vital_id"])
    stored = row.encrypted_payload_json + row.analytics_snapshot_json
    snapshot = json.loads(row.analytics_snapshot_json)
    assert "decrypted_result" not in snapshot
    assert "diastolic_series_note" not in snapshot
    assert "mean_systolic" not in stored
    assert "101.0" not in stored


def test_private_key_not_stored_in_database(uploaded, db):
    keys = db.query(EncryptionKey).all()
    assert keys
    assert all(key.private_key_json is None for key in keys)


def test_authorised_readers_see_decrypted_results(client, uploaded):
    expected = sum(SYSTOLIC) / len(SYSTOLIC)
    pid = uploaded["patient_id"]
    for token, path in [
        (uploaded["doctor"]["token"], f"/api/vitals/patient/{pid}"),
        (uploaded["patient"], "/api/patients/me/vitals"),
    ]:
        rows = client.get(path, headers=auth(token)).json()
        assert rows[0]["decrypted_result"]["mean_systolic"] == pytest.approx(expected, abs=1e-3)


def test_key_file_survives_restart(uploaded, db):
    row = db.get(EncryptedVital, uploaded["response"]["vital_id"])
    restarted = HEEngine(os.environ["EHEALTH_HE_KEY_FILE"])
    assert restarted.decrypt_vector(json.loads(row.encrypted_payload_json)) == pytest.approx(SYSTOLIC, abs=1e-3)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file permissions")
def test_key_file_is_private():
    he_engine.public_key
    assert os.stat(os.environ["EHEALTH_HE_KEY_FILE"]).st_mode & 0o077 == 0


def test_legacy_private_key_and_plaintext_are_migrated(tmp_path):
    db_engine = create_engine(f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}")
    Base.metadata.create_all(bind=db_engine)
    public_key, private_key = paillier.generate_paillier_keypair(n_length=1024)
    legacy = HEEngine()
    legacy._public_key, legacy._private_key = public_key, private_key
    envelope = legacy.encrypt_vector([140.0, 150.0])
    snapshot = {
        "encrypted_result": {"mean_encrypted": legacy.encrypted_mean(envelope)},
        "decrypted_result": {"mean_systolic": 145.0},
        "diastolic_series_note": [90.0, 95.0],
    }
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO encryption_keys (key_label, scheme, public_key_json, private_key_json, created_at) "
                "VALUES ('default_bp_key', 'paillier', :pub, :priv, CURRENT_TIMESTAMP)"
            ),
            {"pub": json.dumps({"n": str(public_key.n)}), "priv": json.dumps({"p": str(private_key.p), "q": str(private_key.q)})},
        )
        conn.execute(
            text(
                "INSERT INTO encrypted_vitals (patient_id, uploaded_by_user_id, he_scheme, encrypted_payload_json, "
                "analytics_snapshot_json, noise_score, bootstrapped, created_at) "
                "VALUES (1, 1, 'paillier', :payload, :snapshot, 0, 0, CURRENT_TIMESTAMP)"
            ),
            {"payload": json.dumps(envelope), "snapshot": json.dumps(snapshot)},
        )

    migrated = HEEngine(str(tmp_path / "key.json"))
    run_startup_migrations(db_engine, he=migrated)

    with db_engine.connect() as conn:
        assert conn.execute(text("SELECT private_key_json FROM encryption_keys")).scalar() is None
        stored = json.loads(conn.execute(text("SELECT analytics_snapshot_json FROM encrypted_vitals")).scalar())
    assert "decrypted_result" not in stored
    assert "diastolic_series_note" not in stored
    assert migrated.public_key.n == public_key.n
    assert stored["key_id"] == migrated.key_id
