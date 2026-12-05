"""KEM and asymmetric wrapping adapters used by the M0/M1 experiments.

The adapters deliberately keep private keys in memory only.  ML-KEM is
provided by ``cryptography`` when its native implementation is available and
by ``kyber-py`` as the required pure-Python fallback.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

AAD = b"synthetic-policy-id"
WRAP_INFO = b"ins-policy-wrap-v1"
DEK_BYTES = 32
AES_NONCE_BYTES = 12
AES_TAG_BYTES = 16
MLKEM768_CIPHERTEXT_BYTES = 1088
X25519_PUBLIC_BYTES = 32
HYBRID_PREFIX_BYTES = X25519_PUBLIC_BYTES + MLKEM768_CIPHERTEXT_BYTES

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _native_mlkem
except ImportError:  # pragma: no cover - exercised on older cryptography wheels
    _native_mlkem = None

try:
    from kyber_py.ml_kem import ML_KEM_768 as _python_mlkem
except ImportError:  # pragma: no cover - dependency is required by requirements.txt
    _python_mlkem = None

PrivateT = TypeVar("PrivateT")
PublicT = TypeVar("PublicT")


@dataclass(frozen=True)
class KeyPair(Generic[PrivateT, PublicT]):
    """An in-memory public/private key pair."""

    private: PrivateT
    public: PublicT


@dataclass(frozen=True)
class HybridPublicKey:
    """The two public keys needed by the hybrid construction."""

    x25519: x25519.X25519PublicKey
    mlkem: Any


@dataclass(frozen=True)
class HybridPrivateKey:
    """The two private keys needed by the hybrid construction."""

    x25519: x25519.X25519PrivateKey
    mlkem: Any


def _derive_wrap_key(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=WRAP_INFO,
    ).derive(shared_secret)


def _derive_hybrid_key(x25519_secret: bytes, mlkem_secret: bytes) -> bytes:
    return _derive_wrap_key(x25519_secret + mlkem_secret)


def _raw_public_bytes(key: Any) -> bytes:
    return key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _raw_private_bytes(key: Any) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


class RSAOAEPAdapter:
    """RSA-OAEP-SHA256 direct DEK wrapping adapter."""

    name: str
    key_size: int
    backend = "native"
    key_storage_format = "DER SubjectPublicKeyInfo / DER PKCS8"

    def __init__(self, key_size: int) -> None:
        if key_size not in (2048, 3072):
            raise ValueError("only RSA-2048 and RSA-3072 are supported")
        self.key_size = key_size
        self.name = f"rsa-{key_size}-oaep"

    def generate_keypair(self) -> KeyPair[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        private = rsa.generate_private_key(
            public_exponent=65537, key_size=self.key_size
        )
        return KeyPair(private=private, public=private.public_key())

    @staticmethod
    def encapsulate(public: rsa.RSAPublicKey) -> tuple[bytes, bytes]:
        secret = os.urandom(DEK_BYTES)
        return secret, RSAOAEPAdapter._encrypt(public, secret)

    @staticmethod
    def decapsulate(private: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
        return private.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def _encrypt(public: rsa.RSAPublicKey, dek: bytes) -> bytes:
        return public.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def wrap(self, public: rsa.RSAPublicKey, dek: bytes, aad: bytes = AAD) -> bytes:
        del aad  # OAEP authenticates the wrapped DEK but has no AAD parameter.
        if len(dek) != DEK_BYTES:
            raise ValueError("DEK must be 32 bytes")
        return self._encrypt(public, dek)

    def unwrap(
        self, private: rsa.RSAPrivateKey, wrapped: bytes, aad: bytes = AAD
    ) -> bytes:
        del aad
        dek = self.decapsulate(private, wrapped)
        if len(dek) != DEK_BYTES:
            raise ValueError("unwrapped DEK has an unexpected length")
        return dek

    def rewrap(
        self,
        old_private: rsa.RSAPrivateKey,
        new_public: rsa.RSAPublicKey,
        wrapped: bytes,
        aad: bytes = AAD,
    ) -> bytes:
        return self.wrap(new_public, self.unwrap(old_private, wrapped, aad), aad)

    def public_key_bytes(self, public: rsa.RSAPublicKey) -> int:
        return len(
            public.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    def private_key_bytes(self, private: rsa.RSAPrivateKey) -> int:
        return len(
            private.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    def encapsulation_bytes(self) -> int:
        return self.key_size // 8

    def wrapped_dek_bytes(self) -> int:
        return self.key_size // 8


class MLKEMAdapter:
    """ML-KEM-768 adapter backed by native cryptography or kyber-py."""

    def __init__(self, backend: str) -> None:
        if backend == "native":
            if _native_mlkem is None:
                raise RuntimeError("native ML-KEM is unavailable")
        elif backend == "python":
            if _python_mlkem is None:
                raise RuntimeError("kyber-py is unavailable")
        else:
            raise ValueError("backend must be native or python")
        self.backend = backend
        self.name = f"ml-kem-768-{backend}"
        self.key_storage_format = (
            "cryptography raw private seed"
            if backend == "native"
            else "kyber-py expanded decapsulation key"
        )

    def generate_keypair(self) -> KeyPair[Any, Any]:
        if self.backend == "native":
            private = _native_mlkem.MLKEM768PrivateKey.generate()
            return KeyPair(private=private, public=private.public_key())
        public, private = _python_mlkem.keygen()
        return KeyPair(private=private, public=public)

    def encapsulate(self, public: Any) -> tuple[bytes, bytes]:
        if self.backend == "native":
            return public.encapsulate()
        return _python_mlkem.encaps(public)

    def decapsulate(self, private: Any, ciphertext: bytes) -> bytes:
        if self.backend == "native":
            return private.decapsulate(ciphertext)
        return _python_mlkem.decaps(private, ciphertext)

    def wrap(self, public: Any, dek: bytes, aad: bytes = AAD) -> bytes:
        if len(dek) != DEK_BYTES:
            raise ValueError("DEK must be 32 bytes")
        shared_secret, kem_ciphertext = self.encapsulate(public)
        nonce = os.urandom(AES_NONCE_BYTES)
        encrypted_dek = AESGCM(_derive_wrap_key(shared_secret)).encrypt(nonce, dek, aad)
        return kem_ciphertext + nonce + encrypted_dek

    def unwrap(self, private: Any, wrapped: bytes, aad: bytes = AAD) -> bytes:
        if len(wrapped) < MLKEM768_CIPHERTEXT_BYTES + AES_NONCE_BYTES + AES_TAG_BYTES:
            raise ValueError("wrapped ML-KEM DEK is truncated")
        kem_ciphertext = wrapped[:MLKEM768_CIPHERTEXT_BYTES]
        nonce_end = MLKEM768_CIPHERTEXT_BYTES + AES_NONCE_BYTES
        nonce = wrapped[MLKEM768_CIPHERTEXT_BYTES:nonce_end]
        encrypted_dek = wrapped[nonce_end:]
        shared_secret = self.decapsulate(private, kem_ciphertext)
        return AESGCM(_derive_wrap_key(shared_secret)).decrypt(
            nonce, encrypted_dek, aad
        )

    def rewrap(
        self, old_private: Any, new_public: Any, wrapped: bytes, aad: bytes = AAD
    ) -> bytes:
        return self.wrap(new_public, self.unwrap(old_private, wrapped, aad), aad)

    def public_key_bytes(self, public: Any) -> int:
        if self.backend == "native":
            return len(_raw_public_bytes(public))
        return len(public)

    def private_key_bytes(self, private: Any) -> int:
        if self.backend == "native":
            return len(_raw_private_bytes(private))
        return len(private)

    @staticmethod
    def encapsulation_bytes() -> int:
        return MLKEM768_CIPHERTEXT_BYTES

    @staticmethod
    def wrapped_dek_bytes() -> int:
        return MLKEM768_CIPHERTEXT_BYTES + AES_NONCE_BYTES + DEK_BYTES + AES_TAG_BYTES


class HybridAdapter:
    """X25519 + ML-KEM-768 hybrid wrapping adapter.

    The two shared secrets are concatenated and fed to HKDF-SHA256 before
    AES-256-GCM encrypts the DEK.  This is a local experimental construction;
    its standardization status remains the PLAN.md V6 item.
    """

    name = "hybrid-x25519-ml-kem-768"
    key_storage_format = "X25519 raw private key + ML-KEM backend format"

    def __init__(self, mlkem_backend: str) -> None:
        self.mlkem = MLKEMAdapter(mlkem_backend)
        self.backend = mlkem_backend

    def generate_keypair(self) -> KeyPair[HybridPrivateKey, HybridPublicKey]:
        x_private = x25519.X25519PrivateKey.generate()
        ml_pair = self.mlkem.generate_keypair()
        return KeyPair(
            private=HybridPrivateKey(x25519=x_private, mlkem=ml_pair.private),
            public=HybridPublicKey(x25519=x_private.public_key(), mlkem=ml_pair.public),
        )

    def encapsulate(self, public: HybridPublicKey) -> tuple[bytes, bytes]:
        x_private = x25519.X25519PrivateKey.generate()
        x_public = _raw_public_bytes(x_private.public_key())
        x_secret = x_private.exchange(public.x25519)
        ml_secret, ml_ciphertext = self.mlkem.encapsulate(public.mlkem)
        return x_secret + ml_secret, x_public + ml_ciphertext

    def decapsulate(self, private: HybridPrivateKey, ciphertext: bytes) -> bytes:
        if len(ciphertext) != HYBRID_PREFIX_BYTES:
            raise ValueError("hybrid KEM ciphertext has an unexpected length")
        x_public_bytes = ciphertext[:X25519_PUBLIC_BYTES]
        ml_ciphertext = ciphertext[X25519_PUBLIC_BYTES:]
        x_public = x25519.X25519PublicKey.from_public_bytes(x_public_bytes)
        x_secret = private.x25519.exchange(x_public)
        ml_secret = self.mlkem.decapsulate(private.mlkem, ml_ciphertext)
        return x_secret + ml_secret

    def wrap(self, public: HybridPublicKey, dek: bytes, aad: bytes = AAD) -> bytes:
        if len(dek) != DEK_BYTES:
            raise ValueError("DEK must be 32 bytes")
        shared_secret, kem_ciphertext = self.encapsulate(public)
        nonce = os.urandom(AES_NONCE_BYTES)
        encrypted_dek = AESGCM(
            _derive_hybrid_key(
                *(
                    shared_secret[:32],
                    shared_secret[32:],
                )
            )
        ).encrypt(nonce, dek, aad)
        return kem_ciphertext + nonce + encrypted_dek

    def unwrap(
        self, private: HybridPrivateKey, wrapped: bytes, aad: bytes = AAD
    ) -> bytes:
        if len(wrapped) < HYBRID_PREFIX_BYTES + AES_NONCE_BYTES + AES_TAG_BYTES:
            raise ValueError("wrapped hybrid DEK is truncated")
        kem_ciphertext = wrapped[:HYBRID_PREFIX_BYTES]
        nonce_end = HYBRID_PREFIX_BYTES + AES_NONCE_BYTES
        nonce = wrapped[HYBRID_PREFIX_BYTES:nonce_end]
        encrypted_dek = wrapped[nonce_end:]
        shared_secret = self.decapsulate(private, kem_ciphertext)
        return AESGCM(
            _derive_hybrid_key(
                *(
                    shared_secret[:32],
                    shared_secret[32:],
                )
            )
        ).decrypt(nonce, encrypted_dek, aad)

    def rewrap(
        self,
        old_private: HybridPrivateKey,
        new_public: HybridPublicKey,
        wrapped: bytes,
        aad: bytes = AAD,
    ) -> bytes:
        return self.wrap(new_public, self.unwrap(old_private, wrapped, aad), aad)

    def public_key_bytes(self, public: HybridPublicKey) -> int:
        return X25519_PUBLIC_BYTES + self.mlkem.public_key_bytes(public.mlkem)

    def private_key_bytes(self, private: HybridPrivateKey) -> int:
        return X25519_PUBLIC_BYTES + self.mlkem.private_key_bytes(private.mlkem)

    def encapsulation_bytes(self) -> int:
        return HYBRID_PREFIX_BYTES

    @staticmethod
    def wrapped_dek_bytes() -> int:
        return HYBRID_PREFIX_BYTES + AES_NONCE_BYTES + DEK_BYTES + AES_TAG_BYTES


def available_mlkem_backends() -> tuple[str, ...]:
    """Return available ML-KEM backends in stable reporting order."""

    backends: list[str] = []
    if _native_mlkem is not None:
        backends.append("native")
    if _python_mlkem is not None:
        backends.append("python")
    return tuple(backends)


def adapter_for_suite(suite: str, *, native_mlkem: bool = True) -> Any:
    """Construct an adapter from the stable suite names used in CSV files."""

    if suite == "rsa-2048-oaep":
        return RSAOAEPAdapter(2048)
    if suite == "rsa-3072-oaep":
        return RSAOAEPAdapter(3072)
    if suite == "ml-kem-768-native":
        if not native_mlkem:
            raise RuntimeError("native ML-KEM is unavailable")
        return MLKEMAdapter("native")
    if suite == "ml-kem-768-python":
        return MLKEMAdapter("python")
    if suite == "hybrid-x25519-ml-kem-768":
        return HybridAdapter("native" if native_mlkem else "python")
    raise ValueError(f"unknown suite: {suite}")
