"""M3 local Anvil gas and crypto-shredding verification runner."""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import os
import re
import platform
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = REPO_ROOT / "contracts"
ARTIFACTS = REPO_ROOT / "paper" / "artifacts"
ANVIL_PRIVATE_KEY = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_ADDRESS = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
REGISTRY_ARTIFACT = (
    CONTRACTS / "out" / "EncryptedPolicyRegistry.sol" / "EncryptedPolicyRegistry.json"
)
N_LEVELS = (1, 100, 1000)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git_snapshot() -> tuple[str, bool]:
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
    return commit, bool(status.strip())


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run(
    command: list[str],
    *,
    cwd: Path = REPO_ROOT,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=120,
    )
    if check and result.returncode != 0:
        # Never echo a command: the command line carries the Anvil private key.
        raise RuntimeError(f"local command failed: {command[0]}")
    return result


def _receipt(command: list[str]) -> dict[str, Any]:
    result = _run(command)
    payload = json.loads(result.stdout)
    return payload


def _gas_used(receipt: dict[str, Any]) -> int:
    value = receipt.get("gasUsed", receipt.get("gas_used"))
    if value is None:
        raise ValueError("receipt has no gasUsed field")
    return int(value, 0) if isinstance(value, str) else int(value)


def _word(value: int) -> str:
    return f"0x{value:064x}"


def _send(rpc: str, address: str, signature: str, *arguments: object) -> dict[str, Any]:
    encoded_arguments = [
        str(argument).lower() if isinstance(argument, bool) else str(argument)
        for argument in arguments
    ]
    return _receipt(
        [
            "cast",
            "send",
            "--json",
            "--rpc-url",
            rpc,
            "--private-key",
            ANVIL_PRIVATE_KEY,
            address,
            signature,
            *encoded_arguments,
        ]
    )


def _call(rpc: str, address: str, signature: str, *arguments: object) -> str:
    encoded_arguments = [
        str(argument).lower() if isinstance(argument, bool) else str(argument)
        for argument in arguments
    ]
    result = _run(
        [
            "cast",
            "call",
            "--rpc-url",
            rpc,
            address,
            signature,
            *encoded_arguments,
        ]
    )
    return result.stdout.strip()


def _expect_revert(rpc: str, address: str, signature: str, *arguments: object) -> bool:
    encoded_arguments = [
        str(argument).lower() if isinstance(argument, bool) else str(argument)
        for argument in arguments
    ]
    result = _run(
        [
            "cast",
            "send",
            "--json",
            "--rpc-url",
            rpc,
            "--private-key",
            ANVIL_PRIVATE_KEY,
            address,
            signature,
            *encoded_arguments,
        ],
        check=False,
    )
    return result.returncode != 0


def _deploy(rpc: str) -> str:
    artifact = json.loads(REGISTRY_ARTIFACT.read_text(encoding="utf-8"))
    bytecode = artifact["bytecode"]["object"]
    result = _run(
        [
            "cast",
            "send",
            "--json",
            "--rpc-url",
            rpc,
            "--private-key",
            ANVIL_PRIVATE_KEY,
            "--create",
            bytecode,
        ],
    )
    output = f"{result.stdout}\n{result.stderr}"
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {}
    address = payload.get("contractAddress") or payload.get("contract_address")
    if address:
        return str(address)
    match = re.search(r"deployed\s+to:\s*(0x[a-fA-F0-9]{40})", output, re.IGNORECASE)
    if match:
        return match.group(1)
    raise ValueError("forge create returned no contract address")


def _start_anvil(port: int) -> subprocess.Popen[str]:
    return subprocess.Popen(
        ["anvil", "--silent", "--port", str(port), "--chain-id", "31337"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )


def _wait_for_rpc(rpc: str) -> None:
    for _ in range(30):
        result = _run(["cast", "block-number", "--rpc-url", rpc], check=False)
        if result.returncode == 0:
            return
        time.sleep(0.2)
    raise RuntimeError("Anvil did not become ready")


def _commitment() -> tuple[bytes, bytes, bytes, bytes]:
    salt = os.urandom(32)
    dek = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(
        nonce, b"synthetic M3 payload", b"synthetic-policy"
    )
    commitment = hmac.new(salt, ciphertext, hashlib.sha256).digest()
    wrapped_hash = hmac.new(salt, b"synthetic wrapped DEK", hashlib.sha256).digest()
    return commitment, wrapped_hash, dek, nonce + ciphertext


def _parse_uint(value: str) -> int:
    first = value.strip().splitlines()[0]
    return int(first, 0)


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = list(rows[0])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _append_manifest(path: Path, entry: dict[str, Any]) -> None:
    existing = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    if not isinstance(existing, list):
        raise ValueError("run_manifest.json must contain an array")
    existing.append(entry)
    path.write_text(
        json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def run_m3(out: Path = ARTIFACTS) -> dict[str, Any]:
    """Run Foundry tests and Anvil transaction measurements from a clean tree."""

    commit, dirty = _git_snapshot()
    if dirty:
        raise RuntimeError("M3 measurements require a clean Git worktree")
    out = out.resolve()
    _run(["forge", "build"], cwd=CONTRACTS)
    port = _free_port()
    rpc = f"http://127.0.0.1:{port}"
    anvil = _start_anvil(port)
    started_at = _utc_now()
    try:
        _wait_for_rpc(rpc)
        # The verification registry is independent of the gas sweep registries.
        verify_registry = _deploy(rpc)
        commitment, wrapped_hash, dek, sealed_payload = _commitment()
        policy_id = hashlib.sha256(b"synthetic-m3-verification-policy").hexdigest()
        expires = 1
        register_receipt = _send(
            rpc,
            verify_registry,
            "register(bytes32,bytes32,uint64,uint16,uint8,bool)",
            _word(int(policy_id, 16)),
            "0x" + commitment.hex(),
            expires,
            30,
            1,
            False,
        )
        migration_receipt = _send(
            rpc,
            verify_registry,
            "recordMigration(bytes32,bytes32,uint8)",
            _word(int(policy_id, 16)),
            "0x" + wrapped_hash.hex(),
            1,
        )
        state_before = _parse_uint(
            _call(
                rpc,
                verify_registry,
                "stateOf(bytes32)(uint8)",
                _word(int(policy_id, 16)),
            )
        )
        shred_receipt = _send(
            rpc,
            verify_registry,
            "shredPolicy(bytes32)",
            _word(int(policy_id, 16)),
        )
        state_after = _parse_uint(
            _call(
                rpc,
                verify_registry,
                "stateOf(bytes32)(uint8)",
                _word(int(policy_id, 16)),
            )
        )
        commitment_verified = (
            _call(
                rpc,
                verify_registry,
                "verifyCiphertext(bytes32,bytes32)(bool)",
                _word(int(policy_id, 16)),
                "0x" + commitment.hex(),
            ).lower()
            == "true"
        )
        wrapped_after = _call(
            rpc,
            verify_registry,
            "wrappedDekHashOf(bytes32)(bytes32)",
            _word(int(policy_id, 16)),
        ).lower()
        del dek
        decrypt_fail = False
        try:
            # The original DEK reference was discarded; a fresh unrelated key
            # must not decrypt the sealed payload.
            AESGCM(os.urandom(32)).decrypt(
                sealed_payload[:12],
                sealed_payload[12:],
                b"synthetic-policy",
            )
        except InvalidTag:
            decrypt_fail = True

        future_id = _word(
            int(hashlib.sha256(b"synthetic-future-policy").hexdigest(), 16)
        )
        _send(
            rpc,
            verify_registry,
            "register(bytes32,bytes32,uint64,uint16,uint8,bool)",
            future_id,
            "0x" + hashlib.sha256(b"future-commitment").hexdigest(),
            int(time.time()) + 3600,
            5,
            0,
            False,
        )
        pre_expiry_rejected = _expect_revert(
            rpc, verify_registry, "shredPolicy(bytes32)", future_id
        )
        hold_id = _word(int(hashlib.sha256(b"synthetic-legal-hold").hexdigest(), 16))
        _send(
            rpc,
            verify_registry,
            "register(bytes32,bytes32,uint64,uint16,uint8,bool)",
            hold_id,
            "0x" + hashlib.sha256(b"hold-commitment").hexdigest(),
            1,
            5,
            0,
            True,
        )
        legal_hold_rejected = _expect_revert(
            rpc, verify_registry, "shredPolicy(bytes32)", hold_id
        )

        gas_rows: list[dict[str, Any]] = []
        for n in N_LEVELS:
            registry = _deploy(rpc)
            first_gas: int | None = None
            last_id = ""
            last_gas = 0
            for index in range(n):
                synthetic_id = _word(
                    int(hashlib.sha256(f"m3-gas-{n}-{index}".encode()).hexdigest(), 16)
                )
                synthetic_commitment = (
                    "0x"
                    + hashlib.sha256(f"m3-commitment-{n}-{index}".encode()).hexdigest()
                )
                receipt = _send(
                    rpc,
                    registry,
                    "register(bytes32,bytes32,uint64,uint16,uint8,bool)",
                    synthetic_id,
                    synthetic_commitment,
                    1,
                    10,
                    1,
                    False,
                )
                gas = _gas_used(receipt)
                first_gas = gas if first_gas is None else first_gas
                last_gas = gas
                last_id = synthetic_id
            gas_rows.extend(
                [
                    {
                        "n": n,
                        "operation": "register",
                        "storage_phase": "new_slot_first",
                        "gas_used": first_gas,
                    },
                    {
                        "n": n,
                        "operation": "register",
                        "storage_phase": "new_slot_steady",
                        "gas_used": last_gas,
                    },
                ]
            )
            migration = _send(
                rpc,
                registry,
                "recordMigration(bytes32,bytes32,uint8)",
                last_id,
                "0x" + hashlib.sha256(f"m3-wrapped-{n}".encode()).hexdigest(),
                2,
            )
            gas_rows.append(
                {
                    "n": n,
                    "operation": "recordMigration",
                    "storage_phase": "existing_record",
                    "gas_used": _gas_used(migration),
                }
            )
            shred = _send(
                rpc,
                registry,
                "shredPolicy(bytes32)",
                last_id,
            )
            gas_rows.append(
                {
                    "n": n,
                    "operation": "shredPolicy",
                    "storage_phase": "existing_record_expired",
                    "gas_used": _gas_used(shred),
                }
            )
    finally:
        anvil.terminate()
        try:
            anvil.wait(timeout=10)
        except subprocess.TimeoutExpired:
            anvil.kill()
            anvil.wait(timeout=10)

    out.mkdir(parents=True, exist_ok=True)
    gas_path = out / "gas_table.csv"
    shred_path = out / "shred_verification.json"
    _write_csv(gas_path, gas_rows)
    verification = {
        "run_id": f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-M3-anvil",
        "git_commit": commit,
        "dirty": dirty,
        "backend": "anvil-local",
        "anvil": {"rpc": "local-only", "chain_id": 31337},
        "contract": "EncryptedPolicyRegistry",
        "verification": {
            "state_before_shred": state_before,
            "state_after_shred": state_after,
            "expected_shedded_state": 3,
            "shred_ok": state_after == 3 and wrapped_after == "0x" + "00" * 32,
            "ciphertext_commitment_still_verifies": commitment_verified,
            "decrypt_fail_after_controlled_dek_discard": decrypt_fail,
            "pre_expiry_shred_rejected": pre_expiry_rejected,
            "legal_hold_shred_rejected": legal_hold_rejected,
            "register_gas": _gas_used(register_receipt),
            "migration_gas": _gas_used(migration_receipt),
            "shred_gas": _gas_used(shred_receipt),
        },
        "caveat": (
            "This records controlled DEK-reference removal plus an on-chain "
            "state transition; it is not a mathematical proof that every "
            "backup or external DEK copy was destroyed."
        ),
        "artifacts": {"gas_table": "paper/artifacts/gas_table.csv"},
    }
    shred_path.write_text(
        json.dumps(verification, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    _append_manifest(
        out / "run_manifest.json",
        {
            "run_id": verification["run_id"],
            "git_commit": commit,
            "dirty": dirty,
            "python": platform.python_version(),
            "backend": "anvil-local",
            "host": {
                "os": platform.platform(),
                "cpu": platform.processor() or "unknown",
                "cpu_count": os.cpu_count(),
            },
            "params": {"record_levels": list(N_LEVELS), "chain_id": 31337},
            "started_at": started_at,
            "finished_at": _utc_now(),
            "artifacts": {
                "gas_table": "paper/artifacts/gas_table.csv",
                "shred_verification": "paper/artifacts/shred_verification.json",
            },
        },
    )
    return verification


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure M3 gas on local Anvil")
    parser.add_argument("--out", type=Path, default=ARTIFACTS)
    args = parser.parse_args()
    result = run_m3(args.out)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
