import json

from sqlalchemy import inspect, text

from app.he_engine import he_engine


def run_startup_migrations(bind, he=he_engine) -> None:
    with bind.begin() as conn:
        patient_columns = {column["name"] for column in inspect(conn).get_columns("patients")}
        # Ownership column (added in a previous iteration).
        if "created_by_user_id" not in patient_columns:
            conn.execute(text("ALTER TABLE patients ADD COLUMN created_by_user_id INTEGER"))
        # NEW: human-readable patient name column. Nullable so the ALTER cannot fail on existing rows.
        if "full_name" not in patient_columns:
            conn.execute(text("ALTER TABLE patients ADD COLUMN full_name VARCHAR(160)"))
        # BACKFILL: for legacy patients that have no name yet but ARE linked to a login account, copy
        # the name from that user. This gives existing records a sensible display name for free.
        conn.execute(
            text(
                """
                UPDATE patients
                SET full_name = (SELECT u.full_name FROM users AS u WHERE u.id = patients.linked_user_id)
                WHERE linked_user_id IS NOT NULL
                  AND (full_name IS NULL OR full_name = '')
                """
            )
        )

        user_columns = {column["name"] for column in inspect(conn).get_columns("users")}
        if "failed_login_count" not in user_columns:
            conn.execute(text("ALTER TABLE users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0"))
        if "locked_until" not in user_columns:
            conn.execute(text("ALTER TABLE users ADD COLUMN locked_until TIMESTAMP"))
        if "last_otp_step" not in user_columns:
            conn.execute(text("ALTER TABLE users ADD COLUMN last_otp_step INTEGER"))

    with bind.begin() as conn:
        stored_private_key = conn.execute(
            text("SELECT private_key_json FROM encryption_keys WHERE private_key_json IS NOT NULL ORDER BY id")
        ).first()
        if stored_private_key:
            he.import_legacy_private_key(json.loads(stored_private_key[0]))
            conn.execute(text("UPDATE encryption_keys SET private_key_json = NULL"))

        legacy_vitals = conn.execute(
            text(
                "SELECT id, analytics_snapshot_json FROM encrypted_vitals "
                "WHERE analytics_snapshot_json LIKE '%decrypted_result%' "
                "OR analytics_snapshot_json LIKE '%diastolic_series_note%'"
            )
        ).all()
        for vital_id, raw_snapshot in legacy_vitals:
            snapshot = json.loads(raw_snapshot)
            plain = snapshot.pop("decrypted_result", None) or {}
            snapshot.pop("diastolic_series_note", None)
            try:
                mean = he.decrypt_mean(snapshot["encrypted_result"]["mean_encrypted"])
                if abs(mean - float(plain["mean_systolic"])) < 1e-3:
                    snapshot["key_id"] = he.key_id
            except (KeyError, TypeError, ValueError, ArithmeticError):
                pass
            conn.execute(
                text("UPDATE encrypted_vitals SET analytics_snapshot_json = :snapshot WHERE id = :id"),
                {"snapshot": json.dumps(snapshot), "id": vital_id},
            )
