from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import x25519

from crypto.envelope import open_envelope, rewrap, seal
from crypto.kem import (
    HybridAdapter,
    MLKEMAdapter,
    RSAOAEPAdapter,
    available_mlkem_backends,
)


def test_m0_native_or_python_mlkem_round_trip() -> None:
    backend = "native" if "native" in available_mlkem_backends() else "python"
    adapter = MLKEMAdapter(backend)
    pair = adapter.generate_keypair()
    dek = b"d" * 32
    wrapped = adapter.wrap(pair.public, dek)
    assert adapter.unwrap(pair.private, wrapped) == dek


def test_m0_aes_and_x25519_are_available() -> None:
    first = x25519.X25519PrivateKey.generate()
    second = x25519.X25519PrivateKey.generate()
    assert first.exchange(second.public_key()) == second.exchange(first.public_key())


def test_m1_seal_rewrap_unwrap_open_for_all_suites() -> None:
    native = "native" in available_mlkem_backends()
    suites = [
        RSAOAEPAdapter(2048),
        RSAOAEPAdapter(3072),
        MLKEMAdapter("native" if native else "python"),
        MLKEMAdapter("python"),
        HybridAdapter("native" if native else "python"),
    ]
    payload = b"synthetic payload only"
    for adapter in suites:
        old = adapter.generate_keypair()
        new = adapter.generate_keypair()
        envelope = seal(payload, adapter, old)
        migrated = rewrap(envelope, adapter, old, new)
        assert migrated.payload_ciphertext == envelope.payload_ciphertext
        assert open_envelope(migrated, adapter, new) == payload
