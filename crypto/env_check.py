"""M0 environment check for the reproducible Windows/Foundry setup."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519

from .kem import DEK_BYTES

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
EXPECTED_KYBER_VERSION = "1.2.0"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _version(package: str) -> str | None:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def _run_version(command: str) -> dict[str, Any]:
    executable = shutil.which(command)
    if executable is None:
        return {"available": False, "version": None, "error": "not found"}
    try:
        completed = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "version": None, "error": type(exc).__name__}
    output = (completed.stdout or completed.stderr).strip()
    return {
        "available": completed.returncode == 0,
        "version": output,
        "error": None if completed.returncode == 0 else f"exit={completed.returncode}",
    }


def _git_state() -> tuple[str | None, bool]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None, True
    return commit, bool(status.strip())


def _native_mlkem_check() -> dict[str, Any]:
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError as exc:
        return {
            "available": False,
            "round_trip": False,
            "reason": f"module unavailable: {type(exc).__name__}",
        }
    try:
        private = mlkem.MLKEM768PrivateKey.generate()
        shared_secret, ciphertext = private.public_key().encapsulate()
        ok = private.decapsulate(ciphertext) == shared_secret
        return {
            "available": bool(ok),
            "round_trip": bool(ok),
            "ciphertext_bytes": len(ciphertext),
            "shared_secret_bytes": len(shared_secret),
            "reason": None if ok else "round trip mismatch",
        }
    except Exception as exc:  # cryptography uses UnsupportedAlgorithm by wheel
        return {
            "available": False,
            "round_trip": False,
            "reason": type(exc).__name__,
        }


def _python_mlkem_check() -> dict[str, Any]:
    try:
        from kyber_py.ml_kem import ML_KEM_768
    except ImportError as exc:
        return {
            "installed": False,
            "version": _version("kyber-py"),
            "round_trip": False,
            "reason": f"module unavailable: {type(exc).__name__}",
        }
    try:
        public, private = ML_KEM_768.keygen()
        shared_secret, ciphertext = ML_KEM_768.encaps(public)
        ok = ML_KEM_768.decaps(private, ciphertext) == shared_secret
        version = _version("kyber-py")
        return {
            "installed": True,
            "version": version,
            "version_expected": EXPECTED_KYBER_VERSION,
            "version_ok": version == EXPECTED_KYBER_VERSION,
            "round_trip": bool(ok),
            "ciphertext_bytes": len(ciphertext),
            "shared_secret_bytes": len(shared_secret),
            "public_key_bytes": len(public),
            "private_key_bytes": len(private),
            "reason": None if ok else "round trip mismatch",
        }
    except Exception as exc:
        return {
            "installed": True,
            "version": _version("kyber-py"),
            "round_trip": False,
            "reason": type(exc).__name__,
        }


def _symmetric_checks() -> dict[str, Any]:
    key = os.urandom(DEK_BYTES)
    nonce = os.urandom(12)
    aad = b"m0-synthetic-policy"
    plaintext = b"synthetic M0 smoke payload"
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    aes_ok = AESGCM(key).decrypt(nonce, ciphertext, aad) == plaintext

    private = x25519.X25519PrivateKey.generate()
    peer = x25519.X25519PrivateKey.generate()
    x_ok = private.exchange(peer.public_key()) == peer.exchange(private.public_key())
    return {
        "aes_256_gcm_round_trip": bool(aes_ok),
        "aes_ciphertext_bytes": len(ciphertext),
        "x25519_round_trip": bool(x_ok),
    }


def collect_environment() -> dict[str, Any]:
    """Collect M0 facts without returning or persisting secret material."""

    native = _native_mlkem_check()
    python_mlkem = _python_mlkem_check()
    selected_backend = "native" if native["available"] else "python"
    fallback_ok = selected_backend == "native" or (
        python_mlkem.get("installed", False)
        and python_mlkem.get("version_ok", False)
        and python_mlkem.get("round_trip", False)
    )
    commit, dirty = _git_state()
    memory_gb = None
    try:
        import psutil

        memory_gb = round(psutil.virtual_memory().total / (1024**3), 3)
    except ImportError:
        pass
    return {
        "checked_at": _utc_now(),
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "host": {
            "os": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "processor": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "ram_gb": memory_gb,
        },
        "temporary_directory": tempfile.gettempdir(),
        "cryptography": {
            "version": _version("cryptography"),
            "native_mlkem_768": native,
        },
        "kyber_py": python_mlkem,
        "selected_backend": selected_backend,
        "fallback_ok": bool(fallback_ok),
        "symmetric": _symmetric_checks(),
        "foundry": {
            "forge": _run_version("forge"),
            "anvil": _run_version("anvil"),
        },
        "git": {"commit": commit, "dirty_before_outputs": dirty},
    }


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _notes(data: dict[str, Any]) -> str:
    native = data["cryptography"]["native_mlkem_768"]
    kyber = data["kyber_py"]
    foundry = data["foundry"]
    return f"""# M0 환경 점검

생성 시각: `{data["checked_at"]}`

## 판정

- 선택 백엔드: **`{data["selected_backend"]}`**
- native `cryptography` ML-KEM-768 왕복: **`{"가능" if native["available"] else "불가"}`**
- `kyber-py` 폴백 왕복: **`{"통과" if kyber.get("round_trip") else "실패"}`**
- `kyber-py` 버전: `{kyber.get("version") or "미설치"}` (요구 버전 `{EXPECTED_KYBER_VERSION}`)
- AES-256-GCM 왕복: **`{"통과" if data["symmetric"]["aes_256_gcm_round_trip"] else "실패"}`**
- X25519 왕복: **`{"통과" if data["symmetric"]["x25519_round_trip"] else "실패"}`**
- Foundry `forge`: `{foundry["forge"]["version"] or "미설치"}`
- Foundry `anvil`: `{foundry["anvil"]["version"] or "미설치"}`
- 측정 시작 전 Git dirty: `{str(data["git"]["dirty_before_outputs"]).lower()}`

## 환경

| 항목 | 값 |
| --- | --- |
| Python | `{data["python"]["version"]}` (`{data["python"]["implementation"]}`) |
| OS | `{data["host"]["os"]}` |
| CPU | `{data["host"]["processor"]}` |
| CPU 논리 코어 | `{data["host"]["cpu_count"]}` |
| RAM (GiB) | `{data["host"]["ram_gb"] if data["host"]["ram_gb"] is not None else "미확인"}` |
| TEMP | `{data["temporary_directory"]}` |
| cryptography | `{data["cryptography"]["version"]}` |

## 재현성·범위

이 점검은 합성 바이트열만 사용했으며 DEK, 개인키, 공유 비밀, 평문을
파일·로그·JSON에 저장하지 않았다. `cryptography` native ML-KEM이 제공되지
않는 환경에서는 `kyber-py=={EXPECTED_KYBER_VERSION}`를 1급 폴백으로 사용한다.
Hybrid의 X25519+ML-KEM 결합은 연구용 HKDF-SHA256 구성으로, 표준화 상태는
`PLAN.md` V6 검증 대상으로 남긴다.
"""


def write_outputs(data: dict[str, Any], artifacts: Path = ARTIFACTS) -> None:
    artifacts.mkdir(parents=True, exist_ok=True)
    _write_json(artifacts / "m0_smoke.json", data)
    (artifacts / "env_notes.md").write_text(
        _notes(data), encoding="utf-8", newline="\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the M0 environment check")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    data = collect_environment()
    write_outputs(data, args.out)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0 if data["fallback_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
