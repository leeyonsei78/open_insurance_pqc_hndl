# AGENTS.md — AI 코딩 에이전트 작업 규칙

이 파일은 **OpenCode·Claude Code·Codex CLI 등 이 저장소에서 작업하는 모든 AI 에이전트**가 가장 먼저 읽는 문서입니다.
사람이 읽는 개요는 `README.md`, 연구 설계는 `PLAN.md`에 있으며, **충돌 시 `PLAN.md` > `AGENTS.md` > `README.md`** 순으로 우선합니다.

---

## 0. 프로젝트 한 문장

> **30년 보존해야 하는 보험 기록을, 지금 수확해 두고 나중에 복호화하는 공격(HNDL)으로부터 어떻게 지키고, 언제 어떻게 파기하는가.**
> 우리는 `AES-256-GCM` 봉투 암호화의 DEK 재래핑 비용과, 보존기한 차등 이관이 노출 시간을 얼마나 줄이는지,
> 온체인 키 파기(`shredPolicy`)의 가스와 복호화 불가를 로컬에서 **실측**한다.

- 논문 주제: *Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against HNDL Threats*
- 저자: 이종재 (Independent Researcher) · 저장소: `leeyonsei78/open_insurance_pqc_hndl` (private)
- 선행 저장소: `open_x402_insurance_guard` → `open_x402_pqc_bottleneck` (컨트랙트·시뮬레이터 형태를 이어받는다)
- 시리즈 위치: 순환담보 → 보험 업무 상태 기반 x402(`open_x402_insurance_guard`) → x402 PQC 서명·가스 병목(`open_x402_pqc_bottleneck`)에 이어지는 **PQC 데이터 보존·파기(본 저장소, 실무 트랙)**

## 1. 최우선 5원칙 (Non-negotiable)

아래 5개는 **어떤 작업에서도 예외 없이** 지킨다. 위반한 커밋은 되돌린다.

### 1.1 사내 실데이터 0% — 합성 원장만 쓴다

- 실제 보험 계약·민원·청구·고객 데이터, 사내 원장 덤프, 실계약 번호, 주민번호, 전화번호를 **읽지도 쓰지도 않는다.**
- 원장은 `simulator/ledger.py`가 `--n --seed`로 생성하는 합성 JSONL만 사용한다(`PLAN.md` 부록 C).
- 보존기한(5/10/30년+)은 **공개 정책**만 인용한다. 출처 확정 전에는 `TO-VERIFY`(`PLAN.md` 부록 A)로 두고 조항을 인용하지 않는다.
- 예시·테스트에 등장하는 이름·번호는 전부 가짜여야 하며, 실데이터처럼 보이는 값을 복사해 오지 않는다.

### 1.2 Windows 11 + Foundry 호환성은 항상 검증한다

사용자 환경은 **Windows 11 + PowerShell + Foundry(`forge`/`anvil`) + Python 3.13** 이다.

- POSIX 전용 모듈(`fcntl`, `pwd`, `resource`) 금지, `/tmp` 하드코딩 금지(`tempfile`/`%TEMP%`).
- 셸 명령은 PowerShell 문법으로 쓴다: `export X=1` ✗ → `$env:X="1"` ✓, `cmd1 && cmd2` ✗ → 별도 줄 또는 `;`.
- Windows에 C 컴파일러가 없는 것을 **정상 상태**로 간주한다. ML-KEM은 `cryptography` native가 안 되면
  `kyber-py`(순수 파이썬)로 **항상 동작**해야 한다(`PLAN.md` M0).
- 줄바꿈: 스크립트·CSV는 LF. `open(..., newline="\n")`.

### 1.3 수치는 `paper/artifacts/`에서만 가져온다

- `README.md`, `PLAN.md`, `paper/draft_en.md`, `paper/summary_ko.md`에 숫자를 쓸 때는 **반드시**
  `paper/artifacts/`의 CSV/JSON에서 복사하고, 표 옆에 생성 스크립트 경로와 커밋을 적는다.
- 산출물에 없는 값은 `TODO(measure)` 또는 `미실행`으로 쓴다. 손으로 채운 표 금지.
- `PLAN.md` §3.6의 계산은 **가정 파라미터 예시**다. 실측값으로 승격하지 않는다.
- 규격값(FIPS 203 바이트 등)은 `(FIPS 203 규격값 — 본 저장소 측정 아님)`처럼 출처를 붙인다.

### 1.4 인용과 가스 수치를 만들지 않는다

- 논문·DOI·arXiv 번호·저자·연도를 추측해 쓰지 않는다. 불확실하면 `TO-VERIFY` + 부록 A의 ID를 적는다.
- 측정하지 않은 gas를 쓰지 않는다. 필요하면 `TODO(measure)` 또는 `가설: …(측정 전)`으로 표시한다.
- **파기 증거를 과장하지 않는다.** 온체인 `Shredded` 이벤트는 변조 방지 감사 기록이지 수학적 삭제 증명이 아니다.
  "복호화 불가를 증명했다"가 아니라 "우리 통제 하의 DEK 참조 제거 + 상태 전이 기록"으로 쓴다(`PLAN.md` §4.5).

### 1.5 커밋 전 `pytest`와 `forge test`를 통과시킨다

```powershell
python -m pytest -q
cd contracts; forge build; forge test -vv; cd ..
```

- 하나라도 실패하면 커밋하지 않는다. 테스트를 `skip`/삭제해 통과시키지 않는다(불가피하면 `xfail` + 사유 + 커밋 메시지).
- 커밋 메시지는 마일스톤 접두어를 쓴다: `M1: measure rewrap latency for five suites`.

## 2. 연구 논지 — 흔들지 말 것

1. **전제:** 보험 기록은 5~30년+ 보존되고, 지금은 RSA/ECC 계열 KEK로 DEK를 감싼다. 공격자는 지금 수확해
   Q-day 이후 복호화한다.
2. **재래핑의 효력:** 재래핑은 **이후 수확분**만 보호한다. 이미 수확된 사본은 되돌릴 수 없다. 따라서 지표는
   "취약 창의 넓이(노출일)"이고, 목표는 창을 빨리 닫는 것이다.
3. **핵심 비교:** 일괄(FIFO) vs 보존기한 차등(P30 우선) vs 차등+만료 제외. 결과는 **보존기한 가중 노출일,
   makespan, p95 완료일, 자원 점유율**로 말한다.
4. **정직성:** 정책적 제외는 "보존기한 종료 시 기밀 의무도 종료된다"는 가정에 기댄다. 이 가정과 잔여 위험을
   논문이 먼저 밝히고 민감도로 답한다(Q-day 시나리오).

## 3. 0원·재현 가능 로컬 환경

| 계층 | 도구 | 규칙 |
| --- | --- | --- |
| 대칭 암호 | `cryptography` AES-256-GCM | nonce 재사용 금지, AAD에 `policyId` |
| KEM | `cryptography` ML-KEM-768 / `kyber-py` 폴백 | 자체 구현 금지, 표준 구현만 |
| 하이브리드 | X25519 + ML-KEM-768, HKDF-SHA256 | 결합 방식은 `TO-VERIFY`(V6) |
| KMS | 로컬 토큰버킷 시뮬레이터 | 실제 KMS/HSM 호출 금지 |
| 체인 | Foundry `anvil` | 메인넷·테스트넷·`--fork-url` 금지 |
| 데이터 | 합성 원장 10,000건 | 실데이터 금지 |

### 3.1 비밀 취급 규칙

- DEK·wrap key·KEK 개인키·시드를 **로그·CSV·JSON·커밋·예외 메시지에 남기지 않는다.**
- 테스트에서 키를 파일로 쓰지 않는다. 필요하면 `tempfile`에 쓰고 즉시 삭제한다.
- `.env`·`*.pem`·`*.key` 커밋 금지. Anvil 기본 키만 사용한다.
- 벤치마크 루프에서 DEK를 리스트에 모아 두지 않는다(측정 후 즉시 폐기).

### 3.2 백엔드 2경로 규칙

| 백엔드 | 설명 | 규칙 |
| --- | --- | --- |
| `native` | `cryptography`(OpenSSL/AWS-LC) | 빠름, Windows 휠에 ML-KEM 포함 여부 확인 |
| `python` | `kyber-py` 순수 파이썬 | **항상 동작해야 하는 1급 경로** |

- 모든 CSV에 `backend` 컬럼을 넣는다.
- **백엔드 간 지연을 논문에서 비교하지 않는다**(구현 언어 차이). 바이트는 비교 가능.
- `native` ML-KEM 불가는 오류가 아니라 환경 기록 사항이다(`env_notes.md`).

### 3.3 실행 1회의 산출물

`paper/artifacts/run_manifest.json`에 실행 단위로 누적한다(덮어쓰기 금지).

```json
{
  "run_id": "<UTC timestamp>-<arm>-<scheme>-n<N>-k<K>-seed<seed>",
  "git_commit": "<sha>",
  "dirty": false,
  "python": "3.13.x",
  "cryptography": "x.y.z",
  "kyber_py": "x.y.z",
  "backend": "native|python",
  "host": {"os": "Windows 11", "cpu": "...", "ram_gb": 0},
  "params": {"n": 10000, "seed": 42, "kms_qps": 200, "workers": 1, "q_day": 2033},
  "started_at": "...", "finished_at": "..."
}
```

`dirty: true`인 실행 결과는 논문에 쓰지 않는다.

## 4. 실험 규율

1. **한 번에 한 축만 바꾼다.** 래핑 체계(S)를 바꾸는 커밋에서 이관 순서(O)를 함께 바꾸지 않는다.
2. **결정론.** 시드는 CLI 인자(기본 42). 같은 커밋·같은 인자로 재실행하면 CSV가 바이트 단위로 동일해야 한다.
3. **반복과 분포.** 지연은 `N≥1000`, 보고는 평균·표준편차·p50·p95. 비율·제외율은 Wilson 95% CI.
4. **워밍업.** 측정 전 조합별 50회 워밍업, 결과에서 제외하고 코드에 명시.
5. **교차검증.** M2의 FIFO 노출 계수가 모형값 0.50에 근접하는지, A1이 §3.6 예시(0.317)와 방향이 맞는지 확인.
   다르면 **계측 코드를 먼저 의심**한다.
6. **실패도 기록.** 가설 기각·폐기 설계는 `paper/artifacts/hypotheses.json`과 원고 부록에 남긴다.
7. **하드웨어 명시.** 호스트가 바뀌면 manifest에 새 호스트로 기록하고, 다른 호스트 지연을 한 표에 섞지 않는다.
8. **외삽 표시.** 측정하지 않은 QPS·`N`·`q`는 모형 계산임을 표에 `extrapolated`/`assumed`로 표시한다.

## 5. 코드 규칙

- Python 3.11+ 호환(집 PC 3.13), 공개 함수 타입 힌트, `ruff` + `black`.
- Solidity 0.8.24+, `forge fmt`, 소스 `contracts/src/`, 테스트 `contracts/test/`.
- 배치: 봉투 암호화·KEM은 `crypto/`, 원장·정책·스케줄러·지표는 `simulator/`, 테스트는 `tests/`.
- CLI는 `argparse`로 `--scheme --arm --n --seed --kms-qps --workers --q-day --out`을 노출한다.
- 실행 로그는 `run_id` 디렉터리에 `summary.json` + 원시 배열로 남긴다.
- 문서는 한국어 우선, 코드 식별자·주석은 영어 허용. 원고는 `paper/draft_en.md`(영어)·`paper/summary_ko.md`(한국어).
- 온체인에는 **키·평문·원장 식별자를 올리지 않는다.** 해시는 salt/HMAC을 쓴다.

## 6. 금지 사항 (Do not)

- 실제 보험사·금융기관 시스템, 실계정, 고객 개인정보, 실자금 사용
- 사내 원장·정책 문서를 이 저장소로 복사
- 메인넷/테스트넷 배포, 유료 API·외부 RPC·클라우드 KMS 사용
- 자체 암호 구현 작성(표준 참조 구현·검증된 라이브러리만)
- 근거 없는 인용·DOI·법조문·보존기한 창작
- 측정하지 않은 gas·지연·노출 수치를 문서·커밋 메시지에 기입
- 파기 증거를 "수학적 삭제 증명"으로 표현
- 테스트를 통과시키려고 단정 조건·검증 로직 약화
- 한 커밋에서 마일스톤 두 개를 섞기
- `mkdir {a,b,c}` 형태의 중괄호 확장(PowerShell에서 동작하지 않음 — 디렉터리는 하나씩)

## 7. 작업 시작 체크리스트

- [ ] `README.md` → `PLAN.md` → 이 파일 순으로 읽었다
- [ ] 지금 진행할 마일스톤(M0–M4)과 **완료 기준**을 확인했다
- [ ] 손댈 파일이 어느 축(S/O/R/K)에 속하는지 안다
- [ ] Windows 11 + Foundry에서 실행되는지 확인할 방법을 정했다
- [ ] 결과를 어디에(`paper/artifacts/`, `run_manifest.json`) 남길지 안다
- [ ] 수치를 새로 쓴다면 그 값의 출처(스크립트·CSV 경로·커밋)를 함께 적었다
- [ ] 비밀키·DEK가 로그·산출물에 새지 않는지 확인했다
- [ ] 커밋 전 `pytest`와 `forge test`를 **둘 다** 돌렸다

## 8. 참고

- NIST FIPS 203: `ML-KEM` (Kyber 계열) — keygen/encaps/decaps, ML-KEM-768 파라미터
- NIST SP 800-38D: `AES-GCM` (nonce·tag 규칙)
- RFC 7748: X25519
- RSA-OAEP(SHA-256) 키 전송 — 레거시 대조군
- 하이브리드 KEM 결합 방식(X-Wing 등) — `TO-VERIFY`(V6)
- 선행 저장소: `open_x402_pqc_bottleneck` — `contracts/`, `benchmarks/`, `paper/artifacts/` 규격 참고
- 문헌 목록 초안과 `TO-VERIFY`: `PLAN.md` §1.2, 부록 A
