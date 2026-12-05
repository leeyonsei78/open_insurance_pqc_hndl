# CLAUDE.md

이 저장소의 **단일 진실 원천(single source of truth)** 은 [`AGENTS.md`](AGENTS.md)입니다.
Claude 계열 도구는 `AGENTS.md`를 먼저 읽고, 아래 요약은 빠른 참조용입니다(충돌 시 `AGENTS.md` 우선).

## 핵심 규칙 요약

1. **최우선 5원칙** — ① 사내 실데이터 0%(합성 원장만) ② Windows 11 + Foundry 호환성 검증 ③ 수치는 `paper/artifacts/`에서만 ④ 인용·가스 창작 금지(`TODO(measure)`) ⑤ 커밋 전 `pytest` + `forge test`.
2. **논지:** 5~30년 보존 기록을 RSA/ECC KEK로 감싸 두면 오늘 수확된 암호문이 Q-day에 복호화된다. 재래핑은 **이후 수확분만** 보호하므로 목표는 취약 창(노출일)을 빨리 닫는 것이다.
3. **비교:** `A0` FIFO 일괄 / `A1` 보존기한 차등(P30→P10→P5) / `A2` 차등 + Q-day 이전 만료 제외 / `A3` +DEK 회전. 지표는 보존기한 가중 노출일·makespan·p95·자원 점유율.
4. **래핑 체계:** `RSA-2048/3072-OAEP` / `ML-KEM-768`(native) / `ML-KEM-768`(pure `kyber-py`) / `Hybrid X25519+ML-KEM-768`. 백엔드 간 **지연**은 비교하지 않는다(바이트는 비교 가능).
5. **0원 환경:** 로컬 `anvil` + 합성 원장 + 로컬 KMS 토큰버킷. 실데이터·실키·실자금·메인넷 금지.
6. **온체인:** `EncryptedPolicyRegistry`에는 암호문 해시(salt 포함)·만료·상태만. 키·평문 금지. 파기 이벤트는 **감사 기록이지 삭제 증명이 아니다**.
7. **결정론·분포:** 시드 고정, 지연 `N≥1000`(p50·p95), 비율은 Wilson 95% CI, 워밍업 50회, `dirty` 실행은 논문에 쓰지 않는다.
8. **실패도 기록:** 기각된 가설·폐기 설계는 `hypotheses.json`·원고 부록에 남긴다.

## 문서 우선순위

`PLAN.md` (연구 설계) > `AGENTS.md` (작업 규칙) > `README.md` (개요)

## 빠른 명령 (Windows PowerShell)

```powershell
python -m pytest -q

cd contracts; forge build; forge test -vv; cd ..

anvil --port 8545 --chain-id 31337

python -m crypto.bench --scheme ml-kem-768 --n 1000 --seed 42
python -m simulator.runner --arm A2 --scheme ml-kem-768 --n 10000 --kms-qps 200 --q-day 2033 --seed 42
```

## 마일스톤

| M | 내용 | 완료 기준 요약 |
| --- | --- | --- |
| M0 | 환경 점검 | ML-KEM 백엔드 판정(`cryptography`/`kyber-py`), `forge`/`anvil` 버전, `pytest` 통과, `env_notes.md` |
| M1 | 봉투 암호화 마이크로벤치 | 5체계 지연·바이트 CSV(N=1,000, p50/p95) |
| M2 | 재래핑 시뮬레이션 | 10,000건 × QPS 3수준 × A0–A2, 노출·makespan·p95 |
| M3 | 온체인 파기 | `EncryptedPolicyRegistry` `forge test` + register/rotate/shred 가스, 복호화 불가 테스트 |
| M4 | 원고 | 모든 수치가 산출물과 1:1, H1–H5 판정 |
