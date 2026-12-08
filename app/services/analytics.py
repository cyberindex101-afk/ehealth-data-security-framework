"""
Secure processing service layer.

Why we keep analytics logic in a service module:
- Routes stay lightweight and readable.
- Crypto/analytics workflows are reusable from API, CLI scripts, and tests.
"""

import json
from typing import Any
from app.he_engine import he_engine


def run_encrypted_bp_analytics(systolic_series: list[float]) -> dict[str, Any]:
    """
    End-to-end encrypted blood pressure analytics pipeline.

    Pipeline steps:
    1) Encrypt input series.
    2) Simulate noise growth and bootstrap refresh if threshold exceeded.
    3) Compute encrypted mean.
    4) Decrypt mean for authorized interpretation (hypertension check).
    5) Compute encrypted Fourier components and decrypt summary magnitudes.

    Returns both encrypted and decrypted outputs to support educational transparency.
    """
    envelope = he_engine.encrypt_vector(systolic_series)

    refreshed, bootstrap_meta = he_engine.bootstrap_if_needed(envelope, threshold=2.0)

    mean_payload = he_engine.encrypted_mean(refreshed)
    decrypted_mean = he_engine.decrypt_mean(mean_payload)

    dft_payload = he_engine.encrypted_dft(refreshed)
    dft_plain = he_engine.decrypt_dft(dft_payload)

    encrypted_result = {
        "engine_mode": he_engine.mode,
        "tenseal_available": he_engine.tenseal_available,
        "bootstrapping": {
            "triggered": bootstrap_meta.bootstrapped,
            "noise_score_after": bootstrap_meta.noise_score,
        },
        "mean_encrypted": mean_payload,
        "dft_encrypted": {
            "component_count": len(dft_payload.get("components", [])),
            "preview": dft_payload.get("components", [])[:3],
        },
    }

    return {
        "encrypted_payload": refreshed,
        "encrypted_result": encrypted_result,
        "decrypted_result": _decrypted_summary(decrypted_mean, dft_plain),
        "dft_components": dft_payload.get("components", []),
    }


def _decrypted_summary(mean: float, dft_plain: list[dict[str, float]]) -> dict[str, Any]:
    return {
        "mean_systolic": mean,
        "hypertension_assessment": he_engine.hypertension_detection(mean),
        "fourier_top_components": sorted(dft_plain, key=lambda x: x["magnitude"], reverse=True)[:5],
    }


def build_vital_snapshot(analytics: dict[str, Any], diastolic_series: list[float]) -> dict[str, Any]:
    return {
        "key_id": he_engine.key_id,
        "encrypted_result": analytics["encrypted_result"],
        "dft_components": analytics["dft_components"],
        "diastolic_encrypted": he_engine.encrypt_vector(diastolic_series) if diastolic_series else None,
    }


def decrypt_vital_snapshot(snapshot: dict[str, Any]) -> dict[str, Any] | None:
    if snapshot.get("key_id") != he_engine.key_id:
        return None
    try:
        mean = he_engine.decrypt_mean(snapshot["encrypted_result"]["mean_encrypted"])
        dft_plain = he_engine.decrypt_dft({"components": snapshot.get("dft_components") or []})
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    return _decrypted_summary(mean, dft_plain)


def vital_view(row: Any, include_uploader: bool = True) -> dict[str, Any]:
    snapshot = json.loads(row.analytics_snapshot_json) if row.analytics_snapshot_json else {}
    view = {
        "id": row.id,
        "patient_id": row.patient_id,
        "he_scheme": row.he_scheme,
        "noise_score": row.noise_score,
        "bootstrapped": row.bootstrapped,
        "encrypted_result": snapshot.get("encrypted_result"),
        "decrypted_result": decrypt_vital_snapshot(snapshot),
        "created_at": row.created_at,
    }
    if include_uploader:
        view["uploaded_by_user_id"] = row.uploaded_by_user_id
    return view
