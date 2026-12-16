# PLAN.md — 연구·구현 계획서

> 저장소: `leeyonsei78/open_insurance_pqc_hndl` (private)
> 저자: 이종재 (Independent Researcher)
> 상태: **M4 초고·실험 보강 완료** (합성·로컬 artifacts 기준)
> 작업 규칙: [`AGENTS.md`](AGENTS.md) · 개요: [`README.md`](README.md)

---

## 1. 연구 질문과 기여

### 1.1 문제

보험사는 민원·계약·청구 기록을 수년에서 수십 년 보존해야 한다. 이 기록들은 지금 대부분
`AES-256` 계열 대칭키로 암호화되어 있고, 그 데이터 키(DEK)는 `RSA` 또는 `ECDSA` 계열
비대칭 키(KEK)로 감싸여(wrapping) 저장된다. 문제는 두 가지다.

1. **HNDL(harvest now, decrypt later)** — 공격자가 오늘 암호문과 감싸인 DEK를 복사해 두면,
   양자컴퓨터가 RSA/ECC를 깨는 시점(Q-day)에 KEK 개인키를 복원해 DEK를 풀고, 보존기한이
   아직 남아 있는 기록의 평문을 얻는다. 보존기한이 30년이면 노출 창도 30년이다.
2. **이관 비용** — 전량을 한 번에 PQC로 재래핑하려면 KMS 호출량·CPU·스토리지 재작성 용량이
   필요하다. 일괄(FIFO) 처리에서는 30년 기록이 마지막에 처리될 수 있어, 가장 오래 보존되는
   기록이 가장 오래 취약하게 남는다.

본 연구는 **DEK만 재래핑**(payload 재암호화 없음)을 전제로, 보존기한 등급에 따라 이관 순서를
정하는 **정책 인지형 차등 재래핑**이 노출 시간과 처리 병목을 얼마나 줄이는지 측정하고,
보존기한이 끝난 기록을 온체인에서 **키 파기(Crypto-Shredding)** 로 종결하는 절차의 비용과
증거 능력을 실측한다.

### 1.2 선행연구와 차별화

| 구분 | 선행 | 본 연구의 차이 |
| --- | --- | --- |
| 표준·전환 배경 | FIPS 203 [1], NIST IR 8547 최종본 [2], KEM 권고 [3], AES-GCM [4], X-Wing 개별 Internet-Draft [5], AWS 하이브리드 TLS·봉투암호화 문서 [6]–[7] | 표준·운영 문서는 암호 구성요소와 전환 배경을 제공하지만, 레코드별 보존기한 순서나 노출창 지표는 정의하지 않는다. 본 연구는 로컬 Hybrid를 X-Wing과 동일한 표준 프로토콜로 주장하지 않는다. |
| HNDL·금융권 전환 맥락 | Mosca [8], Baradziej [9], Blanco-Romero et al. [10], Naranjo Cordero et al. [13], BIS Project Leap [14], 금융보안원 [25], KIRI [26] | 기존 연구·보고서의 장기 기밀성·금융권 전환 맥락을, 합성 보험 원장의 잔여 보존기간과 미래 노출창 측정으로 구체화한다. 외부 자료의 추론·보고 수치를 본 저장소 실측으로 취급하지 않는다. |
| PQC 재래핑·저장 성능 | Lingala et al. [11]의 **객체 스토리지 처리량·저장 오버헤드 실측**, Razzaq [12]의 **엔터프라이즈 재래핑 해석적 모델** | 사내 실데이터 0%: **합성 보험 원장 + 공개 보존기한 정책**만 사용해 재현 가능하며, 실측·모델·측정 대상을 분리해 비교한다. Razzaq의 모델값을 본 연구 M1/M2 실측값으로 인용하지 않는다. |
| Crypto-Shredding·삭제 증거 | Boneh–Lipton [15], Pavliv의 SCDE [16], TeleZK-L2 [17], Ghaly et al. [18], EDPB Guidelines 02/2025 v2.0 [19], GDPR Art. 17 [20], 개인정보 보호법 제21조 [21] | **보존기한 우선순위(장기 HNDL 고위험 우선)**와 만료 후 키 파기 절차를 비교한다. TeleZK-L2는 이관 전략 선행이 아니라 원격의료 zk-SNARK L2와 부속 Key Shredding 사례로 분류한다. 온체인에는 **암호문 해시·만료 시각·상태만** 기록하고, DEK 파기·복호화 실패·가스를 측정하되 삭제의 수학적 증명으로 과장하지 않는다. |
| 국내 보존·보험 블록체인 맥락 | 금소법 시행령 제26조 [22], 신용정보법 제20조의2 [23], 상법 제33조 [24], 보험 블록체인 SLR [27], 건강보험 블록체인 리뷰 [28] | P5/P10/P30은 단일 법정표가 아니라 모델링 등급으로 둔다. 5년·10년 및 보장기간 구조는 공개 근거로 병기하되, P30의 30년은 법정 숫자가 아닌 장기 보장기간 시나리오로 명시한다. |
| 파기 증거 | `capstone_project_beta`의 온체인 기록(평문 저장 한계) | 온체인에는 **암호문 해시·만료 시각·상태만** 기록, DEK는 `ML-KEM-768`/Hybrid로 래핑, 만료 시 키 파기 후 **복호화 불가·가스 실측** |

> 표준·공식 배경과 선행연구의 검증 상태는
> [`paper/references_verified.md`](paper/references_verified.md)에 기록했다.
> 원고와 이 계획서의 인용 번호는 위 검증 목록 [1]–[28]과 동일하다.
> 분석 모델·프리프린트·벤더 문서·규범 자료를 실측 연구와 동일한 근거 수준으로
> 취급하지 않는다. 특히 [11]은 `arXiv:2610.21457` 객체 스토리지 벤치마크이며
> HNDL 이관정책 연구가 아니고, [12]는 실측이 아닌 해석적 모델이다.

검증 후 반영한 정정 사항은 다음과 같다.

- NIST IR 8547은 초안이 아니라 **최종본(2026-10-27)** [2]을 기준으로 한다.
- X-Wing [5]은 RFC가 아닌 **개별 제출 Internet-Draft(-11)** 이며, 본 연구의
  `X25519+ML-KEM-768+HKDF-SHA256` 로컬 결합과 동일하지 않다.
- 국내 보존 맥락은 금소법 시행령 제26조 [22], 신용정보법 제20조의2 [23],
  상법 제33조 [24]를 병기하고, 개인정보 파기 원칙은 개인정보 보호법 제21조
  [21]를 국내 1차 근거로 둔다. EDPB Guidelines 02/2025 v2.0 [19]와 GDPR
  제17조 [20]는 비교·설계 원칙이지 국내 법적 결론이 아니다.
- TeleZK-L2 [17]는 데이터 이관·배치 전략 선행이 아니라 원격의료 데이터 검증
  프레임워크의 Key Shredding 사례로 분류한다.

### 1.3 연구 질문

- **RQ1 (재래핑 비용)** `RSA-2048/3072` → `ML-KEM-768` → `Hybrid X25519+ML-KEM-768`로
  DEK 재래핑을 옮길 때 wrap/unwrap/rewrap 지연과 바이트는 몇 배가 되는가? DEK 회전(payload
  재암호화) 대비 스토리지 재작성은 얼마나 줄어드는가?
- **RQ2 (노출 시간)** 10,000건(5/10/30년+ 혼합) 원장에서 FIFO 일괄과 보존기한 차등 재래핑의
  **보존기한 가중 노출일**과 p95 완료 시점은 얼마나 다른가?
- **RQ3 (병목)** KMS QPS 상한과 CPU/스토리지 중 무엇이 먼저 병목인가? KMS 용량을 늘리면
  노출이 선형으로 줄어드는가, 아니면 다른 자원이 곧 상한이 되는가?
- **RQ4 (온체인 파기)** 등록·이관·파기 트랜잭션 가스는 레코드 수에 O(1)인가? 파기 후
  "복호화 불가"를 어떤 증거로 남길 수 있으며, 그 증거가 **증명하지 못하는 것**은 무엇인가?
- **RQ5 (정책적 제외)** Q-day 이전에 보존기한이 끝나는 기록을 이관 대상에서 제외하는 것이
  정당한가? 그때 절감되는 처리량과, 대신 감수하는 잔여 위험은 얼마인가?

### 1.4 기여

1. **정책 인지형 이관 모형**: 보존기한 등급과 Q-day 시나리오로 HNDL 손실 가능 집합을 정의하고,
   이관 순서가 노출일에 미치는 영향을 닫힌 형태의 예시 계산과 시뮬레이션으로 함께 제시.
2. **DEK-only 재래핑의 비용 구조 실측**: 5개 래핑 체계의 지연·바이트, native/pure-python 2백엔드.
3. **온체인 Crypto-Shredding 최소 설계**: 키를 올리지 않고 해시·만료·상태만 기록하는
   레지스트리와 파기 가스·복호화 불가 테스트, 그리고 그 증거의 한계 명시.
4. **재현 가능한 0원 하네스**: 합성 원장 생성기·시뮬레이터·Foundry 테스트·`run_manifest.json`.

### 1.5 비기여 (Non-goals)

- 실제 보험사 시스템·실계약·고객 데이터·실자금 사용 (전면 금지)
- HSM/KMS 벤더 성능 비교 (로컬 토큰버킷 모형만)
- 새로운 PQC 알고리즘·프로토콜 설계 (FIPS 203 표준 구현만)
- 메인넷 배포·가스 시장 예측
- 법적 보존기한의 해석 확정 (공개 정책을 가정으로 인용)

---

## 2. 위협 모형과 보존기한 정책

### 2.1 HNDL 위협 모형

- 공격자는 시점 `t`에 저장소 사본(암호문 + 감싸인 DEK + 공개키)을 확보한다고 가정한다.
- `q`를 Q-day(양자컴퓨터가 RSA-2048/3072를 현실적 비용으로 깨는 시점)로 두고,
  시나리오 `q ∈ {2030, 2033, 2035, 2040}`을 **가정**으로 둔다. 예측이 아니다.
- 기록 `i`는 만료연도 `e_i`까지 보존된다. `e_i > q`이면 Q-day 시점에도 유효하므로
  수확된 사본이 실제 정보 노출로 이어진다.
- **재래핑의 효력 범위(중요):** 재래핑은 *이후* 수확분만 보호한다. 재래핑 전에 이미 수확된
  사본은 공격자 손에 남아 Q-day에 복호화될 수 있다. 따라서 재래핑의 목적은 "노출을 되돌리는 것"이
  아니라 **"취약 창을 지금 닫는 것"**이며, 노출일 지표는 이 창의 넓이를 잰다.
- 공격자는 저장소 사본을 얻지만 KMS/HSM 내부 키는 얻지 못한다고 가정한다(경계 명시).

### 2.2 보존 등급

| 등급 | 대상(가정) | 보존기한 | 노출 가중치 `w` |
| --- | --- | --- | --- |
| `P5` | 단기 민원 기록 | 5년 | 5 |
| `P10` | 일반 계약 기록 | 10년 | 10 |
| `P30` | 장기·종신·건강보험 계약 | 30년+ (30~50년) | 30 (또는 잔여연수) |

- P5/P10의 공개 근거는 신용정보법·금소법 시행령·상법의 확인된 조문을 참고한다.
  P30의 30년 수치는 법정 고정값이 아니라 장기 보장기간을 나타내는 **모델링 가정**이다
  (상세 검증 기록: `paper/references_verified.md` [22]–[24]).
- `w_i`는 잔여 보존연수 `r_i = max(0, e_i - t0)`로 두는 것을 기본으로 하고, 민감도 분석에서
  등급 고정값(5/10/30)과 비교한다.
- **정책 가정:** 보존기한이 끝난 기록에 대한 법적·규제적 기밀 의무도 종료된다(ρ=0).
  이 가정을 완화하면(ρ>0) Q-day 이전 만료 기록도 이관 대상이 되어 RQ5의 절감이 줄어든다.
  §7에서 민감도 항목으로 다룬다.

### 2.3 Q-day 시나리오

`q`는 측정 대상이 아니라 **시나리오 파라미터**다. 결과 표에는 항상 `q`를 함께 적고,
`q`를 바꿨을 때 결론이 뒤집히는지(예: P5 제외의 정당성)를 민감도로 보고한다.

---

## 3. 노출·병목 지표

### 3.1 기호

| 기호 | 의미 |
| --- | --- |
| `N` | 원장 레코드 수 (기본 10,000) |
| `t0` | 이관 프로그램 시작 시점 |
| `d_i` | 레코드 `i`가 PQC 래핑으로 전환 완료된 시점까지의 일수 (`t0` 기준) |
| `r_i` | `t0` 시점 잔여 보존연수 |
| `e_i` | 만료연도 |
| `q` | Q-day 시나리오 연도 (가정) |
| `K` | KMS 초당 호출 상한 (ops/s) |
| `W` | 워커(프로세스) 수 |
| `s_i` | payload 바이트 |
| `b_w` | 감싸인 DEK 1건의 바이트 |
| `T` | makespan (전량 이관 완료까지 일수) |

### 3.2 노출일과 가중 노출

- **단순 노출일** `E_u = Σ_i d_i` (record-days)
- **보존기한 가중 노출일** `E_w = Σ_i r_i · d_i / Σ_i r_i` (일)
  → "평균적으로 몇 일 동안, 잔여 보존기한 가중으로 취약했는가". 기준선 대비 감소율로 보고.
- **p95 완료일** `quantile_0.95({d_i})` — 장기 기록이 언제 안전해지는지.
- **구간별 취약 비율** `V(τ) = |{i : d_i > τ, e_i > q}| / |{i : e_i > q}|` at `τ ∈ {30, 90, 180, 365}`일.
  정책 결정자가 읽기 쉬운 지표.

### 3.3 HNDL 손실 가능 집합과 정책적 제외

- 손실 가능 집합 `M = { i : e_i > q }` (Q-day 이후에도 보존되는 기록).
- `i ∉ M`은 이관 대상에서 제외하고 만료 시 파기한다(A2). 제외분의 노출 기여는 0으로 계산하되,
  "제외는 법적 보존 의무 종료를 전제로 한 정책 선택"임을 명시한다.
- 제외율 `x = 1 - |M|/N`, 절감 처리량 `= x·N·2` KMS 호출.

### 3.4 처리량·병목

- 이론 makespan 하한 `T_min = 2N / K` (레코드당 unwrap 1 + wrap 1).
- 실제 `T = max(T_KMS, T_CPU, T_IO)`; 각 자원의 점유율과 큐 대기 p95를 기록.
- 재작성 바이트: DEK-only `≈ N·b_w`, DEK 회전 `≈ Σ(s_i + b_w)`.
- CPU 비용은 래핑 체계별 encaps/decaps 지연 × 호출 수로 추정하되, **측정 지연으로만** 계산한다.

### 3.5 온체인 지표

- `gas_register`, `gas_rotate`, `gas_shred` (콜드/웜 스토리지 구분), 이벤트 로그 바이트.
- 레코드 수 `n ∈ {1, 100, 1000}`에서 가스가 O(1)인지(개별 등록 vs Merkle 루트 배치).
- 파기 후 `eth_call`로 상태 `SHEDDED` 확인, 오프체인 복호화 시도 실패(테스트).

### 3.6 예시 계산 (가정 파라미터 — **측정값 아님**)

가정: `N=10,000`, 등급 비중 `s=(P5 0.4, P10 0.4, P30 0.2)`, `w=(5,10,30)`, 처리율 균일,
`q=2033`.

| 순서 | 가중 노출 계수 | 기준선 대비 |
| --- | --- | --- |
| A0 FIFO (무작위 순서) | 0.50 | 100% |
| A1 P30→P10→P5 | `(0.2·0.1·30 + 0.4·0.4·10 + 0.4·0.8·5)/12 = 0.317` | −36.7% |
| A2 A1 + P5 제외(작업량 0.6N) | `(0.2·0.06·30 + 0.4·0.24·10)/10 = 0.132` | −73.6% |

- A1만으로는 0.317(기준선 대비 −36.7%)로 절반까지 줄지 않지만, 30년 기록의 완료 시점은 크게 앞당겨진다.
  A2는 여기에 **Q-day 이전 만료분을 이관하지 않는 정책 선택**을 더해 0.132까지 내린다.
- A2의 절감은 `q`에 의존한다. `q`를 2040으로 밀면 P5 제외분이 줄어 절감이 작아지고,
  `q`를 2030으로 당기면 P30 일부까지 제외 대상이 되어 절감이 커진다(시나리오 민감도, RQ5).
- 이 표는 모형 계산이며, 실제 값은 M2 시뮬레이터 산출물로 대체한다.

---

## 4. 시스템 아키텍처

### 4.1 구성도

```
[합성 원장 생성기]  records.jsonl (id, class, start, expiry, payload_size)
        │
        ▼
[봉투 암호화 계층 crypto/]
  payload --AES-256-GCM(DEK_i)--> ciphertext_i
  DEK_i   --KEM wrap(KEK_old)----> wrapped_dek_i
        │
        ├── M1: 5개 래핑 체계 마이크로벤치 ──► paper/artifacts/m1_*.csv
        │
        ▼
[이관 스케줄러 simulator/]
  A0 FIFO / B1 EDF / A1 등급 차등 / A2 +만료 제외 / A3 +DEK 회전
  제약: KMS QPS K, worker W, IO 상한
        │
        ├── 노출일·makespan·p95 ──► paper/artifacts/m2_*.csv
        │
        ▼
[온체인 레지스트리 contracts/]
  register(policyId, H(ciphertext), expiresAt, class, suite)
  recordMigration(policyId, H(wrapped_dek), suite)
  shredPolicy(policyId)  ← 만료 시 DEK 파기 + 상태 SHEDDED
        │
        └── gas·이벤트 ──► paper/artifacts/m3_gas.csv
```

### 4.2 봉투 암호화와 재래핑 경로

```
seal(payload, KEK_pub):
    DEK = random(32)
    ct  = AES-256-GCM(key=DEK, nonce=random(12), aad=policy_id, payload)
    (K, kem_ct) = KEM.encaps(KEK_pub)
    wrap_key    = HKDF-SHA256(K, info="ins-policy-wrap-v1", 32)
    wrapped_dek = (kem_ct, nonce_w, AES-256-GCM(wrap_key, DEK))
    return (ct, wrapped_dek)

rewrap(wrapped_dek, KEK_old_priv, KEK_new_pub):
    DEK = unwrap(wrapped_dek, KEK_old_priv)      # KMS 호출 1
    return wrap(DEK, KEK_new_pub)                # KMS 호출 1, payload는 건드리지 않음

rotate(payload, ...):                            # A3 대조군
    DEK' = random(32); ct' = AES-256-GCM(DEK', payload); wrap(DEK')
    재작성 바이트 = |payload| + |wrapped_dek|
```

- `RSA-*-OAEP`: `K`를 OAEP-SHA256으로 감싼다(감싼 바이트 = modulus 크기).
- `ML-KEM-768`: FIPS 203 `encaps`/`decaps`, 감싼 바이트 1,088 B.
- `Hybrid X25519+ML-KEM-768`: `K = HKDF(ss_x25519 || ss_mlkem)`, 감싼 바이트 = 32 B + 1,088 B.
- DEK·wrap key는 메모리에서만 다루고 로그·파일·커밋에 남기지 않는다(AGENTS §5).
- AAD에 `policyId`를 넣어 레코드 간 암호문 바꿔치기를 막는다.

### 4.3 이관 스케줄러

| Arm | 규칙 | 목적 |
| --- | --- | --- |
| `A0` | 레코드 ID 순(무작위화된 입력 순서) FIFO | 기준선 |
| `A1` | `P30 → P10 → P5`, 등급 내에서는 만료 임박 순 | 순서 효과 |
| `A2` | A1 + `e_i ≤ q` 제외(만료 시 파기) | 정책 제외 효과 |
| `A3` | A2 + DEK 회전(payload 재작성) | 스토리지 병목 대조군 |

- 스케줄러는 이산사건(discrete-event)으로 모사한다: KMS 토큰버킷(초당 K), 워커 W개,
  IO 대역(바이트/초). 큐 대기·점유율을 레코드별로 기록.
- `--seed`로 입력 순서를 고정하고, 같은 인자 재실행 시 CSV가 바이트 단위로 같아야 한다.

### 4.4 온체인 레지스트리 (`EncryptedPolicyRegistry.sol`)

```solidity
enum State { NONE, ACTIVE, MIGRATED, SHEDDED }

struct PolicyRecord {
    bytes32 ciphertextHash;  // H(salt || ciphertext) — 평문·키는 절대 올리지 않음
    bytes32 wrappedDekHash;  // H(wrapped_dek) 커밋먼트
    uint64  expiresAt;
    uint16  retentionClass;  // 5 / 10 / 30
    uint8   kemSuite;        // 0=RSA, 1=ML-KEM-768, 2=Hybrid
    State   state;
}
```

- `register(...)` 최초 등록, `recordMigration(...)` 재래핑 완료 기록(스위트 변경),
  `shredPolicy(...)` 만료 후 DEK 파기 기록. 파기는 `block.timestamp >= expiresAt`일 때만 허용하고,
  법적 보류(legal hold) 플래그가 켜져 있으면 거부한다.
- 이벤트 `Registered`, `Migrated`, `Shredded(policyId, at, ciphertextHash)` — 파기 감사 추적.
- 조회: `stateOf`, `verifyCiphertext(policyId, hash)` — 파기 후에도 무결성 확인은 가능.
- 저장 슬롯 수를 고정해 레코드 수에 대해 O(1) 가스를 목표로 한다. 대량 등록은 Merkle 루트 +
  개별 이벤트 변형을 M3에서 비교한다.

### 4.5 Crypto-Shredding의 경계 (정직한 한계)

1. **키 파기 ≠ 암호문 삭제.** DEK 사본(백업·HSM export·메모리 덤프·스냅샷)이 하나라도 남으면
   파기는 실패한다. 논문은 파기 성공을 "우리 통제 하의 DEK 참조가 모두 제거됨"으로 정의한다.
2. **온체인 기록은 수학적 삭제 증명이 아니다.** `Shredded` 이벤트는 운영 주체가 서명한
   상태 전이의 변조 방지 감사 기록이며, 제3자에게 "키가 존재하지 않는다"를 영지식으로 증명하지 않는다.
   (가능한 확장: KMS 감사 로그 해시를 함께 커밋 — M3 선택 과제)
3. **해시 확인 공격.** 암호문 해시를 그대로 올리면 사전 대입으로 평문을 확인할 수 있다.
   `salt` 또는 키가 있는 HMAC을 사용하고, salt는 오프체인에 둔다.
4. **재래핑은 과거 수확분을 되돌리지 못한다.** §2.1의 효력 범위를 논문이 먼저 밝힌다.
5. **법적 보존기한은 암호 문제가 아니다.** 보류·소송·감독 요구가 있으면 파기하지 않는다.

---

## 5. 실험 프로토콜

### 5.1 실험군

- **M1**: `S`(5체계) × `B`(native/python, 가능한 조합) × op(keygen/encaps/decaps/wrap/unwrap/rewrap)
  × `N=1,000` (워밍업 50회 제외).
- **M2**: `O`(A0/B1/A1/A2/A3) × `K`(50/200/1000 QPS) × `W`(1/4) × 원장 1종(10,000건) × 시드 42,
  별도 native rewrap calibration과 5개 seed 반복·95% CI·ρ 민감도.
- **M3**: 컨트랙트 함수 3종 × 레코드 수 3수준 × 콜드/웜.

### 5.2 통제 변인

- 동일 원장·동일 시드·동일 호스트. 한 커밋에서 한 축만 바꾼다.
- M1 지연은 백엔드별로만 보고하고 **native vs pure-python 지연을 논문에서 비교하지 않는다**
  (구현 언어 차이). 바이트는 비교 가능.
- M2는 독립 native rewrap calibration p50과 M1 wrap/unwrap·바이트 입력을 사용하고,
  사용한 CSV 경로와 커밋을 manifest에 기록한다. IO 대역은 가정 파라미터로 표시한다.
- KMS QPS는 CLI 인자이며 코드에 하드코딩하지 않는다.

### 5.3 측정 지표 정의

| 지표 | 정의 | 단위 | 산출 |
| --- | --- | --- | --- |
| `wrap_us`, `unwrap_us`, `rewrap_us` | KEM wrap/unwrap 및 재래핑 1회 지연 | µs (p50/p95) | M1 |
| `ct_bytes`, `wrapped_dek_bytes`, `pk_bytes` | 체계별 바이트 | B | M1 |
| `E_u`, `E_w` | §3.2 | record-days / 일 | M2 |
| `T`, `p95_d` | makespan, p95 완료일 | 일 | M2 |
| `q_wait_p95` | KMS 큐 대기 p95 | ms | M2 |
| `util_K`, `util_CPU`, `util_IO` | 자원 점유율 | % | M2 |
| `rewrite_bytes` | 재작성 바이트 | B | M2 |
| `gas_register/rotate/shred` | 트랜잭션 가스 | gas | M3 |
| `shred_ok`, `decrypt_fail` | 파기·복호화 불가 테스트 결과 | bool | M3 |

### 5.4 가설과 판정 기준

| ID | 가설 | 판정 기준(사전 등록) |
| --- | --- | --- |
| **H1** | DEK-only 재래핑은 스토리지 병목을 제거한다 | 재작성 바이트가 `N·b_w`의 ±10% 이내이고, makespan이 `2N/K`의 +20% 이내 → 채택 |
| **H2** | 등급 차등(A1)은 가중 노출을 줄인다 | 기준선 A0 대비 `E_w` 25% 이상 감소 → 채택 (예시 모형 36.7%) |
| **H3** | 만료 제외(A2)가 추가 절감을 준다 | A1 대비 `E_w` 추가 20%p 이상 감소, 처리량은 제외율만큼 감소 → 채택 |
| **H4** | 온체인 파기는 O(1)이고 저렴하다 | `n=1/100/1000`에서 1건당 가스 변화 ±5% 이내, `gas_shred ≤ gas_register` → 채택 |
| **H5** | Hybrid는 실무 비용이 감당 가능하다 | 레코드당 저장 증가 ≤ 4× (RSA-3072 대비), KMS CPU 시간 ≤ 2× → 채택 |

- H1–H5가 기각되면 `paper/artifacts/hypotheses.json`에 기각 사유와 함께 남긴다(삭제 금지).
- 사전 등록 기준은 결과를 본 뒤 바꾸지 않는다. 바꿔야 하면 별도 항목으로 추가하고 사유를 적는다.

### 5.5 규격 기준값 (측정 전 기준표)

| 항목 | 값 | 출처 |
| --- | --- | --- |
| AES-256 key / nonce / tag | 32 B / 12 B / 16 B | SP 800-38D 규격 |
| ML-KEM-768 encapsulation key | 1,184 B | FIPS 203 규격값 (본 저장소 측정 아님) |
| ML-KEM-768 decapsulation key | 2,400 B (expanded), 64 B (seed) | FIPS 203 / 구현 저장형식 |
| ML-KEM-768 ciphertext | 1,088 B | FIPS 203 규격값 |
| ML-KEM-768 shared secret | 32 B | FIPS 203 규격값 |
| X25519 public key / shared secret | 32 B / 32 B | X-Wing 개별 Internet-Draft [5]의 hybrid 맥락; 로컬 결합은 X-Wing과 동일하지 않음 |
| RSA-2048 / RSA-3072 ciphertext | 256 B / 384 B | modulus 크기 |
| Hybrid wrapped DEK | 32 + 1,088 + nonce/tag | 구성상 합 |

> 위 값은 **규격·산술값**이며 이 저장소의 실측이 아니다. 실측 바이트는 M1에서 별도 표로 낸다.

### 5.6 산출물

- `paper/artifacts/m1_latency.csv`, `m1_sizes.csv`
- `paper/artifacts/m2_exposure.csv`, `m2_bottleneck.csv`, `m2_qday_sensitivity.csv`,
  `m2_repeat_runs.csv`, `m2_repeat_summary.csv`, `m2_rho_sensitivity.csv`,
  `m2_robustness_runs.csv`, `m2_robustness_summary.csv`,
  `m2_robustness_summary.json`, `m2_robustness_rho_sensitivity.csv`,
  `m2_robustness_effects.csv`, `m2_robustness_effects.json`,
  `m2_continuous_baseline_runs.csv`, `m2_continuous_baseline_summary.csv`,
  `m2_continuous_baseline_summary.json`, `m2_continuous_baseline_effects.csv`,
  `m2_continuous_baseline_effects.json`, `m2_io_sensitivity_runs.csv`,
  `m2_io_sensitivity_summary.csv`, `m2_io_sensitivity_summary.json`,
  `m1_storage_calibration.csv`, `m1_storage_calibration.json`,
  `m2_exact_oracle_runs.csv`, `m2_exact_oracle_summary.csv`,
  `m2_exact_oracle_summary.json`,
  `m2_bootstrap_effects.csv`, `m2_bootstrap_effects.json`,
  `m2_qps_io_sensitivity_runs.csv`, `m2_qps_io_sensitivity_summary.csv`,
  `m2_qps_io_sensitivity_summary.json`,
  `m2_worker_sensitivity_runs.csv`, `m2_worker_sensitivity_summary.csv`,
  `m2_worker_sensitivity_summary.json`,
  `m2_scale_sensitivity_runs.csv`, `m2_scale_sensitivity_summary.csv`,
  `m2_scale_sensitivity_summary.json`, `m2_scale_a3_equivalence.csv`,
  `m2_workload_sensitivity_runs.csv`, `m2_workload_sensitivity_summary.csv`,
  `m2_workload_sensitivity_summary.json`,
  `m1_storage_e2e.csv`, `m1_storage_e2e.json`,
  `m1_storage_e2e_linux.csv`, `m1_storage_e2e_linux.json`,
  `m2_linux/m2_linux_replication_summary.json`, `m2_linux/run_manifest.json`,
  `m2_rewrap_calibration.csv`, `fig_exposure.svg`
- `paper/artifacts/m3_gas.csv`, `m3_shred.json`
- `paper/artifacts/env_notes.md`, `run_manifest.json`, `hypotheses.json`

---

## 6. 마일스톤

### M0 — 환경 점검

- `crypto/env_check.py`: Python·OS, `cryptography` 버전과 `MLKEM768PrivateKey` 사용 가능 여부,
  `kyber-py` 폴백 왕복, AES-256-GCM·X25519 왕복, `forge`/`anvil` 버전, TEMP 경로, CPU/RAM.
- **완료 기준**: `python -m pytest -q` 통과, `env_notes.md`에 백엔드 판정 기록, `m0_smoke.json` 생성.
- 판정 규칙: native ML-KEM이 `UnsupportedAlgorithm`이면 `backend=python`(`kyber-py`)으로 진행하고
  그 사실을 기록한다. Windows 휠에 ML-KEM이 없어도 실험은 계속 가능해야 한다.

### M1 — 봉투 암호화 마이크로벤치

- `crypto/kem.py`(5체계 어댑터), `crypto/envelope.py`(seal/rewrap/rotate/shred),
  `crypto/bench.py`, `crypto/storage_calibration.py`.
- **완료 기준**: N=1,000, 워밍업 50, p50/p95가 담긴 CSV 2종. seal→rewrap→unwrap→open 왕복 테스트.
  바이트 표는 구현 저장형식(seed/expanded)을 구분해 기록하고, 합성 envelope의
  DEK-only·payload rotation 로컬 파일 연산은 별도 calibration으로 기록한다.

### M2 — 합성 원장 재래핑 시뮬레이션

- `simulator/ledger.py`(부록 C 규격), `policy.py`, `scheduler.py`(A0–A3/B1),
  `metrics.py`, `runner.py`, `repeat.py`, `crypto/calibration.py`.
- **완료 기준**: 10,000건 × QPS 3수준 × A0–A3/B1 실행, `E_w`·`T`·`p95`·`util`·
  `rewrite_bytes` CSV, 실제 rewrap calibration, 5-seed CI·ρ 민감도 및
  30-seed robustness artifact와 paired effect CI, 연속형 위험 우선 baseline,
  IO 가정 민감도, N≤8 exact scheduling oracle, paired percentile-bootstrap
  robustness interval, KMS-QPS × IO two-factor sensitivity, worker-parallelism
  sensitivity, end-to-end envelope storage benchmark, workload-scale sensitivity,
  A3 order-equivalence check, and independent workload-model sensitivity.
  같은 시드 재실행 시 CSV 동일(해시 비교). §3.6 모형값과 방향이 맞는지 교차검증.

### M3 — 온체인 Crypto-Shredding

- `contracts/foundry.toml`, `contracts/src/EncryptedPolicyRegistry.sol`,
  `contracts/test/EncryptedPolicyRegistry.t.sol`, `contracts/script/M3Gas.s.sol`.
- **완료 기준**: `forge build`·`forge test -vv` 통과. 등록/이관/파기 가스 CSV. 파기 후
  `state == SHEDDED`이고 오프체인 복호화가 실패하는 테스트. 만료 전 파기 거부 테스트.

### M4 — 원고

- `paper/draft_en.md`, `paper/summary_ko.md`, `paper/references_verified.md`,
  `paper/submission_readiness.md`.
- **완료 기준**: 모든 수치가 `paper/artifacts/`에서 복사되었고 표 옆에 생성 스크립트·커밋이 적혀 있다.
  측정/가정/외삽이 구분되어 있고, H1–H5 판정과 기각 사유가 부록에 있다.

### 6.1 세션 단위 권장 순서 (각 세션 = 커밋 1개)

1. M0 env_check + 테스트 → `M0: add environment check and backend verdict`
2. M1 kem/envelope + 왕복 테스트 → `M1: add KEK adapters and envelope rewrap`
3. M1 벤치 CSV → `M1: measure rewrap latency and sizes for five suites`
4. M2 ledger/policy → `M2: add synthetic ledger and retention policy`
5. M2 scheduler A0 → `M2: add FIFO scheduler and exposure metrics`
6. M2 A1/A2 + 결과 → `M2: compare tiered and expiry-excluded rewrap`
7. M3 컨트랙트 + 테스트 → `M3: add EncryptedPolicyRegistry with shredding`
8. M3 가스 실측 → `M3: measure register/rotate/shred gas`
9. M4 원고 → `M4: add English draft and Korean summary`

---

## 7. 위험과 한계

| 위험 | 영향 | 대응 |
| --- | --- | --- |
| KMS를 토큰버킷으로 모형화 | 실제 HSM 지연·배치 호출과 다름 | 외부 타당성 한계로 명시, 지연은 M1 실측값으로 구동 |
| 순수 파이썬 ML-KEM이 느림 | M1 지연이 실제 HSM과 다름 | 백엔드별 보고, 논문 결론은 바이트·노출·가스 중심 |
| Q-day 불확실 | RQ5 결론이 시나리오에 의존 | `q` 4수준 민감도, 결론 뒤집힘 여부 보고 |
| 보존기한 정책의 법적 해석 | P5/P10/P30 가정 오류 | [21]–[24]의 서로 다른 구조를 병기하고, P30은 모델링 가정으로 유지하며 법적 결론을 내리지 않음 |
| 재래핑이 과거 수확분을 못 되돌림 | 과대 주장 위험 | §2.1·§4.5에 먼저 명시 |
| 온체인 해시 확인 공격 | 개인정보 추론 | salt/HMAC, salt 오프체인 |
| 10,000건 개별 등록 가스 폭증 | 온체인 비용 과대 | Merkle 루트 배치 변형 비교 |
| Windows 휠 편차 | 재현 실패 | `kyber-py` 순수 경로 상시 지원, `env_notes.md` 기록 |

---

## 8. 산출물·로그 규격

`paper/artifacts/run_manifest.json`에 실행 단위로 누적 기록한다(덮어쓰지 않는다).

```json
{
  "run_id": "<UTC timestamp>-<arm>-<scheme>-n<N>-k<K>-seed<seed>",
  "git_commit": "<sha>",
  "dirty": false,
  "python": "3.13.x",
  "cryptography": "x.y.z",
  "kyber_py": "x.y.z",
  "forge": "x.y.z",
  "anvil": "x.y.z",
  "backend": "native|python",
  "host": {"os": "Windows 11", "cpu": "...", "ram_gb": 0},
  "params": {"n": 10000, "seed": 42, "kms_qps": 200, "workers": 1, "q_day": 2033,
             "class_shares": [0.4, 0.4, 0.2], "scheme": "ml-kem-768"},
  "started_at": "...", "finished_at": "..."
}
```

- `dirty: true`인 실행은 논문에 쓰지 않는다.
- CSV 헤더는 LF, UTF-8, 고정 스키마. 같은 입력·같은 커밋이면 SHA-256이 같아야 한다.
- 그림은 스크립트가 SVG로 생성하고, 손으로 편집하지 않는다.

---

## 9. 논문 구성 (초안)

1. Introduction — HNDL, 장기 보험 기록, 재래핑 비용, 기여 3가지
2. Background & Threat Model — 봉투 암호화, KEK 회전, Q-day 시나리오, 효력 범위
3. Related Work — 재래핑 벤치마크, 이관·만료 설계, crypto-shredding 및 증거 경계
4. Policy-Aware Tiered Re-wrapping — 노출 모형, 스케줄러, 알고리즘
5. On-Chain Crypto-Shredding Registry — 설계, 가스, 증거의 한계
6. Evaluation — M1 비용, M2 노출·병목, M3 가스, H1–H5
7. Discussion — 정책적 제외, 법적 보존, 잔여 위험
8. Limitations & Threats to Validity
9. Conclusion
Appendix — 규격값, 원장 생성 규격, 기각 가설, 재현 명령

---

## 10. 재현·투고 전 체크리스트

- [ ] `python -m pytest -q` 통과 (Windows 11, Python 3.13)
- [ ] `cd contracts; forge build; forge test -vv` 통과
- [ ] 모든 표의 수치가 `paper/artifacts/` CSV와 1:1 대응, 스크립트·커밋 표기
- [ ] `run_manifest.json`의 `dirty`가 모두 `false`
- [ ] 가정값(Q-day, 보존기한, QPS)이 본문에 명시되고 결과표에 함께 표기
- [x] 검증된 인용 목록과 원고 References 대조 — `paper/references_verified.md`; 남은 부분확인은 원고의 한계·귀속 문장으로 표시
- [ ] 파기 증거의 한계(§4.5)가 본문에 있음
- [ ] 실데이터·실키·실자금 미사용 확인
- [ ] 저자·소속·CRediT·funding·competing interests 확정

---

## 11. 저자 확인 필요 (Open Questions)

1. 제목 확정: 현재 안은 "Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for
   Long-Term Insurance Records against Harvest-Now-Decrypt-Later (HNDL) Threats". 축약형 필요 여부.
2. 투고 후보: `KSII TIIS` / `IEEE Access` / `Applied Sciences` / 국내 KCI — 1편(순환담보) 투고 일정과 겹치지 않게 순서 조정.
3. 보존기한 5/10/30년 모델의 법률·정책 적용 관계 검토 — 30년은 법정 숫자가 아닌 모델링 가정으로 유지.
4. Q-day 시나리오 기본값(2033)과 민감도 범위(2030–2040) 동의 여부.
5. 온체인 파기 증거에 KMS 감사 로그 해시를 포함할지(M3 선택 과제).

---

## 부록 A. 참고문헌 검증 잔여 항목

| ID | 내용 | 상태 |
| --- | --- | --- |
| V1 | Razzaq (2026-11) HNDL 재래핑 연구의 서지(저자·학회·DOI) | 해소 — `references_verified.md` [12] |
| V2 | TeleZK-L2의 이관 전략·성능 주장 | 부분 해소 — 실재·성격은 확인했으나 이관 전략 선행으로 사용하지 않음 [17] |
| V3 | SCDE의 정의와 원문 | 해소 — `references_verified.md` [16] |
| V4 | 보존기한 5년/10년/30년+의 공개 근거 | 해소 — [22]–[24]; 30년은 모델링 가정 |
| V5 | FIPS 203 ML-KEM-768 파라미터·바이트 | 부분 해소 — 표준·파라미터 집합 확인; 본문 바이트는 M1 실측값만 사용 |
| V6 | X25519+ML-KEM-768 결합 방식(X-Wing 등) 표준화 상태 | 부분 해소 — X-Wing은 개별 Internet-Draft이며 로컬 결합과 동일하지 않음 |
| V7 | `cryptography` ML-KEM 지원 버전과 Windows 휠 포함 여부 | 확인 완료 — M0 artifact |
| V8 | `kyber-py` API·버전·저장 형식(seed/expanded) | 확인 완료 — M0 artifact |

> 부분 해소 항목은 논문에서 표준·법적 사실·실측값으로 과장하지 않고, 자료 유형과
> 불확실성을 함께 표시한다. 보류 문헌은 `paper/references_verified.md`에 별도로 남긴다.

## 부록 B. Windows 11 환경 체크 (M0에서 스크립트로 자동화)

```powershell
python --version
python -c "import cryptography, sys; print(cryptography.__version__)"
python -c "from cryptography.hazmat.primitives.asymmetric import mlkem; k=mlkem.MLKEM768PrivateKey.generate(); K,c=k.public_key().encapsulate(); print(len(c), k.decapsulate(c)==K)"
python -c "from kyber_py.ml_kem import ML_KEM_768; ek,dk=ML_KEM_768.keygen(); K,c=ML_KEM_768.encaps(ek); print(len(c), ML_KEM_768.decaps(dk,c)==K)"
forge --version
anvil --version
```

- `UnsupportedAlgorithm`이 나오면 정상 상태로 간주하고 `backend=python`으로 기록한다.
- 경로는 `C:\work\open_insurance_pqc_hndl`, 임시 경로는 `%TEMP%`만 사용한다.

## 부록 C. 합성 원장 생성 규격

| 필드 | 규격 |
| --- | --- |
| `record_id` | `REC-000001` … `REC-010000` |
| `retention_class` | `P5` 40% / `P10` 40% / `P30` 20% (시드 고정) |
| `start_date` | `t0` 이전 `min(retention, 20)`년 구간에 균등 분포 |
| `expires_at` | `start_date + retention` (P30은 30~50년 균등) |
| `payload_bytes` | 로그정규, 중앙값 4 KB, 1 KB~64 KB 절단 |
| `kem_suite` | 초기값 `RSA-3072-OAEP`, 이관 후 `ML-KEM-768`/Hybrid |
| `state` | `ACTIVE` / `MIGRATED` / `SHEDDED` |

- 만료된 레코드는 생성 시 제외한다(활성 원장만).
- 생성기는 `--n --seed --out`만 노출하고, 산출 JSONL의 SHA-256을 manifest에 기록한다.
