"""
Secure processing service layer.

Why we keep analytics logic in a service module:
- Routes stay lightweight and readable.
- Crypto/analytics workflows are reusable from API, CLI scripts, and tests.
"""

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

    hyper = he_engine.hypertension_detection(decrypted_mean)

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

    decrypted_result = {
        "mean_systolic": decrypted_mean,
        "hypertension_assessment": hyper,
        "fourier_top_components": sorted(dft_plain, key=lambda x: x["magnitude"], reverse=True)[:5],
    }

    return {
        "encrypted_payload": refreshed,
        "encrypted_result": encrypted_result,
        "decrypted_result": decrypted_result,
    }
