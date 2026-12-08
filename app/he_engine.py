"""
Homomorphic Encryption (HE) engine abstraction.

Design goals:
1) Attempt TenSEAL detection for CKKS capability.
2) Provide a guaranteed operational fallback using Paillier (phe) + NumPy.
3) Expose encrypted analytics primitives needed by the framework:
   - encryption/decryption
   - mean computation
   - hypertension risk evaluation
   - encrypted DFT (Fourier components)
   - bootstrapping simulation (noise refresh)

Important educational note:
- The fallback path is clearly documented as a **CKKS-like simulation** because Paillier
  is additive homomorphic, not full CKKS. We still demonstrate the secure-processing
  workflow and operation lifecycle expected by the architecture.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from phe import paillier
from phe.paillier import EncryptedNumber

from app.config import settings

KEY_BITS = 2048


@dataclass
class EngineMetadata:
    """Container for engine mode and synthetic noise tracking."""

    mode: str
    noise_score: float
    bootstrapped: bool


class HEEngine:
    """
    Main encryption engine used by secure processing routes.

    The engine keeps an in-memory keypair for runtime processing. For persistent key
    management and demonstration of key lifecycle, routes also store serialized key
    descriptors in the `encryption_keys` table.
    """

    def __init__(self, key_file: str | None = None) -> None:
        self.key_file = Path(key_file) if key_file else None
        self._public_key: paillier.PaillierPublicKey | None = None
        self._private_key: paillier.PaillierPrivateKey | None = None
        self.tenseal_available = False
        self.mode = "paillier_ckks_simulation"

        # Attempt to import TenSEAL. If import works, we note availability. For this
        # educational build we still default to deterministic fallback operations to keep
        # persistence and transparency simple.
        try:
            import tenseal  # noqa: F401

            self.tenseal_available = True
        except Exception:
            self.tenseal_available = False

    def _write_key_file(self, private_key: paillier.PaillierPrivateKey) -> None:
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({"n": str(private_key.public_key.n), "p": str(private_key.p), "q": str(private_key.q)})
        fd = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)

    def _load_keys(self) -> None:
        if self._private_key is not None:
            return
        if self.key_file and self.key_file.exists():
            data = json.loads(self.key_file.read_text(encoding="utf-8"))
            public_key = paillier.PaillierPublicKey(int(data["n"]))
            private_key = paillier.PaillierPrivateKey(public_key, int(data["p"]), int(data["q"]))
        else:
            public_key, private_key = paillier.generate_paillier_keypair(n_length=KEY_BITS)
            if self.key_file:
                self._write_key_file(private_key)
        self._public_key, self._private_key = public_key, private_key

    def import_legacy_private_key(self, descriptor: dict[str, Any]) -> bool:
        if not self.key_file or self.key_file.exists() or self._private_key is not None:
            return False
        p, q = int(descriptor["p"]), int(descriptor["q"])
        public_key = paillier.PaillierPublicKey(p * q)
        self._write_key_file(paillier.PaillierPrivateKey(public_key, p, q))
        return True

    @property
    def public_key(self) -> paillier.PaillierPublicKey:
        self._load_keys()
        return self._public_key

    @property
    def private_key(self) -> paillier.PaillierPrivateKey:
        self._load_keys()
        return self._private_key

    @property
    def key_id(self) -> str:
        return hashlib.sha256(str(self.public_key.n).encode()).hexdigest()[:16]

    # -------------------------------------------------------------------------
    # Serialization helpers
    # -------------------------------------------------------------------------
    def _serialize_encrypted_number(self, c: EncryptedNumber) -> dict[str, Any]:
        """Serialize one Paillier ciphertext so it can be stored in JSON/DB."""
        return {
            "ciphertext": str(c.ciphertext(be_secure=False)),
            "exponent": c.exponent,
        }

    def _deserialize_encrypted_number(self, payload: dict[str, Any]) -> EncryptedNumber:
        """Rebuild encrypted number object from serialized payload."""
        return EncryptedNumber(
            self.public_key,
            int(payload["ciphertext"]),
            int(payload["exponent"]),
        )

    # -------------------------------------------------------------------------
    # Key descriptor helpers for persistence/audit visibility
    # -------------------------------------------------------------------------
    def public_key_descriptor(self) -> dict[str, Any]:
        """Return serializable public key details."""
        return {"n": str(self.public_key.n), "g": str(self.public_key.g)}

    # -------------------------------------------------------------------------
    # Encryption / decryption primitives
    # -------------------------------------------------------------------------
    def encrypt_vector(self, values: list[float]) -> dict[str, Any]:
        """
        Encrypt a float vector using Paillier with precision control.

        Returns an envelope containing:
        - mode (to show fallback or primary implementation)
        - encrypted vector payload
        - synthetic noise metadata (for bootstrapping simulation)
        """
        encrypted = [self.public_key.encrypt(v, precision=1e-4) for v in values]
        return {
            "mode": self.mode,
            "values": [self._serialize_encrypted_number(c) for c in encrypted],
            "noise_score": float(len(values) * 0.05),
            "bootstrapped": False,
        }

    def decrypt_vector(self, envelope: dict[str, Any]) -> list[float]:
        """Decrypt an encrypted vector envelope back into plaintext floats."""
        encrypted = [self._deserialize_encrypted_number(x) for x in envelope["values"]]
        return [float(self.private_key.decrypt(c)) for c in encrypted]

    # -------------------------------------------------------------------------
    # Secure processing primitives
    # -------------------------------------------------------------------------
    def encrypted_mean(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """
        Compute mean over encrypted values.

        Homomorphic math:
        - Paillier supports encrypted addition and scalar multiplication.
        - Mean = (sum of encrypted values) * (1/n), with scalar multiplication.
        """
        encrypted = [self._deserialize_encrypted_number(x) for x in envelope["values"]]
        if not encrypted:
            raise ValueError("Cannot compute mean of empty encrypted series")

        total = encrypted[0]
        for item in encrypted[1:]:
            total = total + item

        mean_encrypted = total * (1.0 / len(encrypted))

        result = {
            "mode": self.mode,
            "mean_cipher": self._serialize_encrypted_number(mean_encrypted),
            "noise_score": float(envelope.get("noise_score", 0.0) + len(encrypted) * 0.12),
            "bootstrapped": bool(envelope.get("bootstrapped", False)),
        }
        return result

    def decrypt_mean(self, mean_payload: dict[str, Any]) -> float:
        """Decrypt encrypted mean payload to plaintext float."""
        c = self._deserialize_encrypted_number(mean_payload["mean_cipher"])
        return float(self.private_key.decrypt(c))

    def hypertension_detection(self, mean_value: float, systolic_threshold: float = 140.0) -> dict[str, Any]:
        """
        Produce a deterministic hypertension interpretation from decrypted mean.

        In additive schemes, direct encrypted comparison is not native. This stage models
        a secure enclave / authorized decryption boundary used for clinical interpretation.
        """
        return {
            "systolic_threshold": systolic_threshold,
            "mean_systolic": mean_value,
            "is_hypertensive": bool(mean_value > systolic_threshold),
        }

    def encrypted_dft(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """
        Compute DFT-like frequency descriptors while preserving encrypted workflow semantics.

        Approach:
        - We apply homomorphic linear combinations to approximate real and imaginary terms.
        - For each frequency k, we compute:
            Re[k] = sum_n x[n] * cos(2pi kn/N)
            Im[k] = -sum_n x[n] * sin(2pi kn/N)
        - Multiplication by plaintext scalar is supported in Paillier fallback.
        """
        encrypted = [self._deserialize_encrypted_number(x) for x in envelope["values"]]
        n = len(encrypted)
        if n == 0:
            return {"mode": self.mode, "components": []}

        components: list[dict[str, Any]] = []
        for k in range(n):
            real_acc = None
            imag_acc = None
            for idx, x_enc in enumerate(encrypted):
                angle = 2.0 * math.pi * k * idx / n
                real_term = x_enc * math.cos(angle)
                imag_term = x_enc * (-math.sin(angle))
                real_acc = real_term if real_acc is None else real_acc + real_term
                imag_acc = imag_term if imag_acc is None else imag_acc + imag_term

            components.append(
                {
                    "k": k,
                    "real": self._serialize_encrypted_number(real_acc),
                    "imag": self._serialize_encrypted_number(imag_acc),
                }
            )

        return {
            "mode": self.mode,
            "components": components,
            "noise_score": float(envelope.get("noise_score", 0.0) + n * 0.3),
        }

    def decrypt_dft(self, dft_payload: dict[str, Any]) -> list[dict[str, float]]:
        """Decrypt encrypted DFT components into numeric frequency-domain descriptors."""
        output: list[dict[str, float]] = []
        for comp in dft_payload.get("components", []):
            real = self.private_key.decrypt(self._deserialize_encrypted_number(comp["real"]))
            imag = self.private_key.decrypt(self._deserialize_encrypted_number(comp["imag"]))
            magnitude = float(np.sqrt(real**2 + imag**2))
            output.append({"k": int(comp["k"]), "real": float(real), "imag": float(imag), "magnitude": magnitude})
        return output

    def bootstrap_if_needed(self, envelope: dict[str, Any], threshold: float = 2.0) -> tuple[dict[str, Any], EngineMetadata]:
        """
        Simulate bootstrapping refresh when synthetic noise exceeds threshold.

        Educational simulation:
        - Real CKKS bootstrapping is a complex ciphertext refresh primitive.
        - Here we emulate it via authorized decrypt->re-encrypt refresh to show the system
          lifecycle and monitoring flow expected by the architecture chapter.
        """
        noise = float(envelope.get("noise_score", 0.0))
        if noise <= threshold:
            return envelope, EngineMetadata(mode=self.mode, noise_score=noise, bootstrapped=False)

        plain = self.decrypt_vector(envelope)
        refreshed = self.encrypt_vector(plain)
        refreshed["noise_score"] = float(max(0.1, noise * 0.25))
        refreshed["bootstrapped"] = True

        return refreshed, EngineMetadata(
            mode=self.mode,
            noise_score=float(refreshed["noise_score"]),
            bootstrapped=True,
        )


# Create a single process-wide engine instance.
# This keeps behavior deterministic for service-level calls.
he_engine = HEEngine(settings.he_key_file)
