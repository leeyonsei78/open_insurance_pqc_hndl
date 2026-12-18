# open_insurance_pqc_hndl

**Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against Harvest-Now-Decrypt-Later (HNDL) Threats**
장기 보험 기록의 HNDL(수확 후 복호화) 위협에 대응하는 보존기한 우선순위 재래핑과 온체인 키 파기 — 재현 가능한 0원 로컬 실험 저장소

[![status](https://img.shields.io/badge/status-Submitted%20to%20CSI-brightgreen)](#8-현재-상태-status)
[![data](https://img.shields.io/badge/data-100%25%20synthetic-brightgreen)](#4-0원합성-데이터-원칙)
[![cost](https://img.shields.io/badge/experiment%20cost-0%20KRW-brightgreen)](#4-0원합성-데이터-원칙)

> **한 줄 요지** — 지금 훔쳐 두고(harvest) 양자컴퓨터가 나온 뒤 복호화(decrypt later)하는 위협은
> 보험 기록처럼 **30년 넘게 보존해야 하는 데이터**에서 가장 오래 노출된다. 이 저장소는
> ① `AES-256-GCM` 봉투 암호화의 **DEK 재래핑**(payload 재암호화 없이 KEK만 교체)을
> `RSA-2048/3072` → `ML-KEM-768` → `Hybrid X25519+ML-KEM-768`로 옮길 때의 지연·바이트를 재고,
> ② 10,000건 합성 원장에서 **일괄(FIFO) vs 보존기한 차등 재래핑**의 HNDL 노출 시간·KMS/CPU 병목을 비교하며,
> ③ 만료 시 DEK를 파기하고 온체인에 파기 상태를 남기는 **Crypto-Shredding**의 가스와 복호화 불가를 로컬에서 실측한다.
> **사내 실데이터는 0%** — 합성 원장과 공개 보존기한 정책만 쓴다.

---

## 1. 연구 개요 (Overview)

| 항목 | 내용 |
| --- | --- |
| 주제 | 장기 보험 기록의 HNDL 대응: 보존기한 정책 인지형 차등 재래핑과 온체인 Crypto-Shredding |
| 문제 | 30년 보존 기록을 지금 RSA/ECDSA 계열 KEK로 감싸 두면, 오늘 수확된 암호문이 Q-day 이후 복호화된다. 전량을 한 번에 PQC로 옮기는 일괄 재래핑은 KMS·CPU·스토리지 용량에 막혀 **노출 시간이 길어지고**, 보존기한이 짧아 곧 파기될 기록까지 비용을 쓴다. |
| 방법 | `cryptography`(native ML-KEM-768·AES-256-GCM·X25519) + `kyber-py`(순수 파이썬 폴백) 봉투 암호화 마이크로벤치, 10,000건 합성 보험 원장 이산사건 시뮬레이션, Foundry(`forge`/`anvil`) 온체인 레지스트리 가스 실측 |
| 지표 | wrap/unwrap/rewrap 지연(µs, p50/p95), 암호문·키 바이트, 노출일·보존기한 가중 노출, makespan, KMS 큐 대기 p95, 재작성 바이트, `register`/`rotate`/`shredPolicy` gas |
| 데이터 | 합성 보험 원장 10,000건(5년/10년/30년+ 혼합) + 공개 보존기한 정책. **실제 계약·고객·민원 데이터 사용 안 함** |
| 비용 | 외부 API·클라우드·실자금 **0원** (로컬 EVM + 표준 규격 구현) |
| 선행 | `leeyonsei78/open_x402_insurance_guard` → `leeyonsei78/open_x402_pqc_bottleneck`에 이어지는 세 번째 `open_` 논문 저장소. `capstone_project_beta`의 평문 온체인 저장 한계를 보완한다 |
| 목표 | SCIE/Scopus급 제1저자 논문 1편 (박사 통합 프레임워크의 PQC 데이터 보존 트랙) |

전체 연구 설계는 **[`PLAN.md`](PLAN.md)**, AI 코딩 에이전트(OpenCode 등) 작업 규칙은 **[`AGENTS.md`](AGENTS.md)** 를 봅니다.
에이전트는 `AGENTS.md` → `PLAN.md` → 이 문서 순으로 읽습니다.

### 1.1 이 저장소가 답하려는 질문

1. **(R1) 재래핑 비용** — DEK만 재래핑할 때 `RSA-2048/3072` 대비 `ML-KEM-768`·Hybrid의 지연과 바이트는 몇 배이며, payload 재암호화(DEK 회전)와 비교해 스토리지 재작성은 얼마나 줄어드는가?
2. **(R2) 노출 시간** — 5년/10년/30년+ 혼합 원장 10,000건에서 일괄 재래핑과 보존기한 차등 재래핑의 **보존기한 가중 노출**과 p95 완료 시간은 얼마나 다른가?
3. **(R3) 병목** — 같은 총량에서 KMS QPS와 CPU/스토리지 중 무엇이 먼저 병목인가? KMS 용량을 올리면 노출이 선형으로 줄어드는가?
4. **(R4) 온체인 파기** — `EncryptedPolicyRegistry`의 등록·이관·파기 가스는 레코드 수에 O(1)인가? 파기 후 복호화 불가를 어떤 증거로 남길 수 있고, 그 증거가 **증명하지 못하는 것**은 무엇인가?
5. **(R5) 정책적 제외** — Q-day 이전에 보존기한이 끝나 파기될 기록을 이관 대상에서 빼는 것이 정당하며, 그 절감은 얼마인가? (Q-day 시나리오 민감도)

> R1–R5는 모두 **측정 또는 명시적 가정**으로만 답합니다. 측정 전 수치는 문서에 쓰지 않고 `TODO(measure)`로 둡니다.

## 2. 비교 축 (Comparison axes)

| 축 | 수준(levels) | 무엇을 재는가 | 실험 위치 |
| --- | --- | --- | --- |
| **S** 래핑 체계 | `RSA-2048-OAEP` / `RSA-3072-OAEP` / `ML-KEM-768`(native) / `ML-KEM-768`(pure, `kyber-py`) / `Hybrid X25519+ML-KEM-768` | keygen·encaps·decaps·rewrap 지연(µs), 암호문·키 바이트 | M1 `crypto/` |
| **R** 보존 등급 | `P5`(민원 5년) / `P10`(일반 계약 10년) / `P30`(장기·종신·건강 30년+) 혼합 | 등급별 잔여 보존기한, 이관 우선순위 | M2 `simulator/` |
| **O** 이관 순서 | `A0` FIFO / `B1` EDF / `A1` 등급 차등 / `A2` 만료 제외 / `A3` DEK 회전 | 노출일·가중 노출·makespan·p95 | M2 `simulator/` |
| **K** 용량 제약 | KMS QPS `50/200/1000` × worker `1/4` | 큐 대기 p95, KMS 포화도, makespan | M2 `simulator/` |
| **B** 백엔드 | `native`(`cryptography`) / `python`(`kyber-py`) | 지연(백엔드별로만 보고), 바이트(교차 비교 가능) | M1 `crypto/` |

**기준선(baseline)** 은 언제나 `S=RSA-3072-OAEP`, `O=A0`, `K=중간(200 QPS, worker 1)`, `B=native` 입니다.
개선 수치는 이 기준선 대비 배수와 감소율로 보고합니다.

## 3. 디렉터리 구조 (Layout)

```
open_insurance_pqc_hndl/
├── README.md                    # 이 문서: 개요 · 비교 축 · 실행법
├── PLAN.md                      # 연구 설계서 (RQ, 노출 모형, 아키텍처, 실험 프로토콜, 마일스톤)
├── AGENTS.md                    # AI 코딩 에이전트(OpenCode) 작업 규칙 — 최우선 규칙
├── CLAUDE.md                    # Claude 계열 도구용 진입점 (→ AGENTS.md)
├── requirements.txt             # Python 의존성
├── crypto/                      # 봉투 암호화: KEM 백엔드, AES-256-GCM, 재래핑, 키 파기
├── simulator/                   # 합성 원장, 정책·스케줄러(A0–A3/B1/C1), 민감도·효과 분석
├── contracts/
│   ├── src/                     # EncryptedPolicyRegistry.sol (M3)
│   └── test/                    # Foundry 테스트 (M3)
├── tests/                       # pytest: 결정론·경계값·교차검증 회귀
└── paper/
    ├── draft_en.md              # 영문 원고
    ├── summary_ko.md            # 국문 요약
    ├── references_verified.md   # 검증 참고문헌 기록
    ├── submission_readiness.md  # 저널 중립 투고 점검표
    └── artifacts/               # 논문 표·그림의 원천 (CSV/JSON/SVG)
```

| 경로 | 역할 | 채울 시점 |
| --- | --- | --- |
| `crypto/` | `kem.py`(S 백엔드), `envelope.py`(seal/rewrap/shred), `bench.py`(M1), `env_check.py`(M0) | M0–M1 |
| `simulator/` | `ledger.py`(합성 원장·workload profiles), `policy.py`(A0–A3/B1/C1), `scheduler.py`, `repeat.py`·`effects.py`·`continuous_baseline.py`·`io_sensitivity.py`·`qps_io_sensitivity.py`·`worker_sensitivity.py`·`scale_sensitivity.py`·`workload_sensitivity.py` | M2 |
| `contracts/` | `EncryptedPolicyRegistry.sol` + 가스 계측 스크립트 | M3 |
| `tests/` | 시드 고정 회귀, 노출 수식 단위 테스트, 컨트랙트-시뮬레이터 교차검증 | M0부터 계속 |
| `paper/artifacts/` | 표·그림 원천 데이터와 `run_manifest.json` | M0부터 누적 |

> 초기 뼈대 단계의 `.gitkeep` 안내는 역사적 기록이며, 현재 저장소에는 M0–M4
> 코드·원고·산출물이 포함되어 있습니다. 빈 디렉터리를 만들 때
> `mkdir {a,b,c}` 형태의 중괄호 확장은 PowerShell에서 동작하지 않으므로
> 디렉터리는 **하나씩** 만듭니다.

## 4. 0원·합성 데이터 원칙

실제 보험사 시스템·실계약·고객 개인정보·실자금을 **일절 사용하지 않습니다.**

| 구성요소 | 대체 대상 | 실제 사용 |
| --- | --- | --- |
| 합성 보험 원장 10,000건 | 사내 계약·민원·청구 원장 | 시드 고정 생성기만 |
| 보존기한 정책(5/10/30년+) | 사내 기록관리 규정 | 공개 정책과 모델링 가정으로 구분 |
| KMS/HSM | 사내 키관리 시스템 | 로컬 토큰버킷·프로세스 내 키 |
| 온체인 레지스트리 | 운영 블록체인 | 로컬 `anvil` (메인넷·테스트넷 금지) |
| 암호 구현 | 상용 HSM 펌웨어 | FIPS 203/`AES-GCM` 참조 구현·검증된 라이브러리만 |

## 5. Windows 11 빠른 시작 (Quickstart)

집 PC(Windows 11, PowerShell)에서:

```powershell
# 1) 저장소
cd C:\work
git clone https://github.com/leeyonsei78/open_insurance_pqc_hndl.git
cd open_insurance_pqc_hndl

# 2) 파이썬 환경 (집 PC는 Python 3.13)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -r requirements.txt

# 3) 확인 (M0에서 테스트가 추가되기 전에는 "no tests ran"이 정상입니다)
python -m pytest -q

# 4) Foundry 확인 (M3)
forge --version
cd contracts; forge build; forge test -vv; cd ..

# 5) 에이전트 세션
opencode
```

M1/M2 calibration·반복·가설 산출물 재현:

```powershell
python -m simulator.runner --scheme ml-kem-768-native --arm all --n 10000 --seed 42 --kms-qps 200 --workers 1 --q-day 2033 --out paper/artifacts
python -m crypto.calibration --out paper/artifacts
python -m simulator.repeat --out paper/artifacts
python -m simulator.repeat --out paper/artifacts --seeds 42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71 --prefix m2_robustness
python -m simulator.effects --input paper/artifacts/m2_robustness_runs.csv --out paper/artifacts/m2_robustness_effects.csv
python -m simulator.continuous_baseline --out paper/artifacts
python -m simulator.effects --input paper/artifacts/m2_continuous_baseline_runs.csv --out paper/artifacts/m2_continuous_baseline_effects.csv --comparisons C1:A1
python -m simulator.io_sensitivity --out paper/artifacts
python -m simulator.qps_io_sensitivity --out paper/artifacts
python -m simulator.worker_sensitivity --out paper/artifacts
python -m simulator.scale_sensitivity --out paper/artifacts
python -m simulator.workload_sensitivity --out paper/artifacts
python -m crypto.storage_calibration --out paper/artifacts
python -m crypto.storage_e2e --out paper/artifacts
# Ubuntu VM / separate host-specific artifact stem
python3 -m crypto.storage_e2e --out paper/artifacts --prefix m1_storage_e2e_linux
python -m simulator.exact_oracle --out paper/artifacts
python -m simulator.bootstrap_effects --out paper/artifacts
python -m simulator.hypotheses --out paper/artifacts/hypotheses.json
```

OpenCode 세션 안에서:

1. `/models` — 사용할 모델 선택
2. `/init` — 저장소를 스캔해 `AGENTS.md`를 갱신·확장 (기존 규칙 삭제 금지)
3. 첫 지시 예시:

```text
AGENTS.md와 PLAN.md를 먼저 읽어라.
M0 범위만 진행한다: crypto/env_check.py 를 만들어
① Python 3.13에서 cryptography 의 MLKEM768PrivateKey 사용 가능 여부,
② 불가 시 kyber-py 폴백 동작,
③ AES-256-GCM·X25519 왕복,
④ forge/anvil 버전을 점검하고 paper/artifacts/env_notes.md 와 m0_smoke.json 을 남겨라.
측정하지 않은 값은 쓰지 말고 '미실행'으로 남겨라.
```

## 6. 실험군 요약 (Arms)

| Arm | 래핑 | 이관 순서 | 확인하려는 것 |
| --- | --- | --- | --- |
| **A0** | RSA-3072 → ML-KEM-768 (또는 Hybrid) | FIFO 일괄 | 기준선: 노출 시간과 makespan |
| **A1** | 동일 | P30 → P10 → P5 차등 | 순서만 바꿨을 때의 노출 감소 (R2) |
| **A2** | 동일 | 차등 + Q-day 이전 만료 기록 제외 | 정책적 제외의 추가 절감 (R5) |
| **A3** | 동일 | A2 + DEK 회전(payload 재암호화) | 스토리지 병목 대조군 (선택) |
| **B1** | 동일 | 전체 기록 earliest-expiry-first (EDF) | 단순 만료일 정렬 baseline |
| **C1** | 동일 | 전체 레코드 잔여 보존기간 내림차순 | 연속형 위험 우선 비교군 |
| **C1** | 동일 | 전체 레코드 잔여 보존기간 내림차순 | 연속형 위험 우선 비교군 |

각 Arm은 동일 원장·동일 시드·동일 QPS에서 실행하고 `--ordering`, `--scheme` 플래그로만 전환합니다.

## 7. 마일스톤 (M0–M4)

| M | 내용 | 완료 기준 요약 |
| --- | --- | --- |
| **M0** | 환경 점검 | Python 3.13 + `cryptography` ML-KEM-768(또는 `kyber-py` 폴백) 왕복, `forge`/`anvil` 버전, `pytest` 통과, `env_notes.md` 기록 |
| **M1** | 봉투 암호화 마이크로벤치 | 5체계 × wrap/unwrap/rewrap, N=1,000, p50/p95, 바이트 표 CSV, 합성 envelope calibration 및 3-suite end-to-end storage benchmark |
| **M2** | 합성 원장 재래핑 시뮬레이션 | 10,000건 × KMS QPS 3수준 × A0–A3/B1/C1, 실제 rewrap·로컬 storage calibration, 5/30-seed CI·rho·IO·QPS×IO 민감도, worker·workload-scale·독립 workload-model 민감도, N≤8 exact oracle, 노출·makespan·p95 산출물 |
| **M3** | 온체인 레지스트리 | `EncryptedPolicyRegistry.sol` `forge test` 통과, register/rotate/shred gas CSV, 파기 후 복호화 불가 테스트 |
| **M4** | 원고·투고 준비 | `paper/draft_en.md`, `paper/summary_ko.md`, `paper/submission_readiness.md` — 모든 수치가 `paper/artifacts/`와 1:1 |

## 8. 현재 상태 (Status)

- [x] **M0-a** 저장소 뼈대 — `README`, `PLAN`, `AGENTS`, `CLAUDE`, `.gitignore`, `requirements.txt`, 6개 디렉터리
- [x] **M0** 환경 점검 — ML-KEM 백엔드 판정, Foundry 버전, `env_notes.md`
- [x] **M1** 봉투 암호화 마이크로벤치·저장소 calibration — `crypto/envelope.py`, `crypto/bench.py`, `crypto/storage_calibration.py`, `crypto/storage_e2e.py`
- [x] **M2** 합성 원장 재래핑 시뮬레이션 — `simulator/`, 반복·calibration·rho 민감도 포함
- [x] **M3** 온체인 Crypto-Shredding — `contracts/src/EncryptedPolicyRegistry.sol`
- [x] **M4** 원고 — `paper/draft_en.md`, `paper/summary_ko.md`
- [x] **투고** — 2026-12-18 *Computer Standards & Interfaces* (CSI, Elsevier · Subscription $0) 투고 완료 (`CSI-D-26-02216`)

M0–M4 산출물이 생성되었으며, 실험 수치는 `paper/artifacts/` 산출물과
`run_manifest.json`에서만 인용합니다.
Windows와 Ubuntu VM의 storage 결과는 각각 `m1_storage_e2e.csv`와
`m1_storage_e2e_linux.csv`로 분리하며, 두 실행환경의 지연 분포를 합치지
않습니다.
Ubuntu VM의 전체 M2 runtime 재현 결과는 `paper/artifacts/m2_linux/`에
별도 manifest와 함께 보관하며, 동일 물리 호스트 위 VM이므로 독립 하드웨어
replication으로 해석하지 않습니다.

## 9. English summary

This repository hosts a reproducible, zero-cost testbed for protecting long-retention insurance records
against harvest-now-decrypt-later (HNDL) adversaries. Records are sealed with per-record
AES-256-GCM data-encryption keys (DEKs) whose keys are wrapped under an asymmetric key-encryption key
(KEK); migrating from RSA-2048/3072 wrapping to ML-KEM-768 (FIPS 203) or a hybrid X25519+ML-KEM-768
construction requires re-wrapping DEKs, not re-encrypting payloads. We measure (i) wrap/unwrap/re-wrap
latency and byte footprints for five wrapping suites on Windows 11 with a native `cryptography` backend
and a pure-Python `kyber-py` fallback, (ii) on a 10,000-record synthetic ledger with 5-, 10-, and
30-year-plus retention classes, how naive FIFO re-wrapping compares with policy-aware tiered
re-wrapping under KMS throughput caps of 50/200/1,000 operations per second in terms of
retention-weighted exposure days, makespan, and p95 completion, and (iii) gas costs and
decryption-impossibility checks for an on-chain `EncryptedPolicyRegistry` that stores only ciphertext
hashes, expiry timestamps, and state, and that records key destruction (`shredPolicy`) on a local Anvil
chain. No production data, keys, funds, or third-party systems are used; every number in the paper comes
from a committed script run recorded in `paper/artifacts/run_manifest.json`.

## 10. 시리즈·라이선스·주의

- 시리즈: `open_x402_insurance_guard`(보험 업무 상태 기반 x402) → `open_x402_pqc_bottleneck`(PQC 서명·가스 병목) → **본 저장소**(PQC 데이터 보존·파기)
- 라이선스: 미정 (공개 저장소, 라이선스 추후 확정)
- 실제 보험사 시스템·실계정·고객 개인정보·실자금을 사용하지 않습니다. 모든 원장은 합성(synthetic)입니다.
- PQC는 NIST 표준(FIPS 203) 참조 구현만 사용하며 자체 암호 설계를 하지 않습니다.
- Crypto-Shredding은 **키 파기**이지 암호문 삭제가 아니며, 온체인 기록은 파기 사실의 변조 방지 감사 기록이지 수학적 삭제 증명이 아닙니다. 이 한계는 논문이 먼저 밝힙니다(`PLAN.md` §4.5).
