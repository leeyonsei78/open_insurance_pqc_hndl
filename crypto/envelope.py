"""AES-256-GCM envelope encryption and DEK-only rewrapping."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .kem import AES_NONCE_BYTES, DEK_BYTES, AAD


@dataclass(frozen=True)
class Envelope:
    """An encrypted payload and its wrapped data-encryption key."""

    suite: str
    aad: bytes
    payload_nonce: bytes
    payload_ciphertext: bytes
    wrapped_dek: bytes


def seal(
    payload: bytes,
    adapter: Any,
    keypair: Any,
    *,
    aad: bytes = AAD,
) -> Envelope:
    """Encrypt a payload with a fresh DEK and wrap that DEK."""

    dek = os.urandom(DEK_BYTES)
    payload_nonce = os.urandom(AES_NONCE_BYTES)
    payload_ciphertext = AESGCM(dek).encrypt(payload_nonce, payload, aad)
    wrapped_dek = adapter.wrap(keypair.public, dek, aad)
    return Envelope(
        suite=adapter.name,
        aad=aad,
        payload_nonce=payload_nonce,
        payload_ciphertext=payload_ciphertext,
        wrapped_dek=wrapped_dek,
    )


def rewrap(
    envelope: Envelope,
    adapter: Any,
    old_keypair: Any,
    new_keypair: Any,
) -> Envelope:
    """Rewrap only the DEK while preserving the payload ciphertext."""

    wrapped_dek = adapter.rewrap(
        old_keypair.private,
        new_keypair.public,
        envelope.wrapped_dek,
        envelope.aad,
    )
    return Envelope(
        suite=adapter.name,
        aad=envelope.aad,
        payload_nonce=envelope.payload_nonce,
        payload_ciphertext=envelope.payload_ciphertext,
        wrapped_dek=wrapped_dek,
    )


def open_envelope(envelope: Envelope, adapter: Any, keypair: Any) -> bytes:
    """Unwrap the DEK and decrypt the payload."""

    dek = adapter.unwrap(keypair.private, envelope.wrapped_dek, envelope.aad)
    return AESGCM(dek).decrypt(
        envelope.payload_nonce,
        envelope.payload_ciphertext,
        envelope.aad,
    )


def rotate(
    envelope: Envelope,
    payload: bytes,
    adapter: Any,
    keypair: Any,
) -> Envelope:
    """Rotate the DEK and rewrite the payload for the A3 control arm."""

    del envelope
    return seal(payload, adapter, keypair)
