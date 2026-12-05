# SCIE 투고 준비 현황

> 저널 중립적 사전 점검표. 실제 투고 전에는 목표 저널의 author guidelines와
> 최신 SCIE 등재 여부를 별도로 확인한다.

## 현재 확보된 요소

- 영문 초고와 국문 요약: `draft_en.md`, `summary_ko.md`
- 검증 참고문헌 및 인용 경계: `references_verified.md`
- M1 실측, M2 5-seed 사전등록 반복, 30-seed robustness, paired effect CI
- 연속형 위험 우선 baseline C1 및 IO 속도 민감도
- 합성 envelope의 DEK-only·payload rotation 로컬 저장소 calibration
- N≤8 모든 eligible 순서 열거를 통한 exact scheduling oracle
- 30-seed paired percentile-bootstrap robustness intervals
- KMS-QPS × IO two-factor sensitivity with explicit A3/A2 crossover
- Worker `1/4` parallelism sensitivity with resource-utilization reporting
- End-to-end `seal`/`rewrap`/`rotate`/`open` storage benchmark across three suites
- Independent Ubuntu VM execution of the same end-to-end storage benchmark, kept
  separate from the Windows artifact
- Independent Ubuntu VM execution of the complete M2 runtime pipeline, with
  12 host-specific provenance entries and deterministic-output comparison
- Workload-scale sensitivity from `N=1000` to `N=100000` and A3 order-equivalence artifact
- Independent workload-model sensitivity across retention mix, payload size, and record recency
- M3 로컬 Anvil gas·상태전이·통제된 복호화 실패 검증
- 실행 provenance: `paper/artifacts/run_manifest.json`
- 모든 실험 데이터: 합성 원장과 로컬 산출물만 사용

## 투고 전에 반드시 확정할 항목

1. **목표 저널**: 제목 길이, 초록 형식, 본문 분량, 참고문헌 스타일,
   figure/table 제출 규격을 저널 지침에 맞춘다.
2. **저자 정보**: 영문 저자명, 소속, 교신저자, 이메일, ORCID를 확정한다.
3. **필수 선언**: funding, competing interests, author contributions,
   ethics/data consent, data and code availability 문구를 저자 확인 후 확정한다.
4. **영문 교정**: 전문 교정 또는 원어민 검토 후 문장·용어를 통일한다.
5. **그림·표 제출본**: SVG/CSV 기반 결과를 저널의 PDF·고해상도 figure 형식으로
   변환하고, 각 수치의 artifact 경로를 내부 제출 기록에 남긴다.
6. **최종 인용 대조**: DOI, 법령 최신본, Internet-Draft 상태, 프리프린트 여부를
   제출 직전에 다시 확인한다.

## 심사 대응용 핵심 한계

- M2는 실제 KMS/HSM·운영 스토리지 benchmark가 아닌 결정론적 시뮬레이션이다.
- IO 속도는 가정 파라미터이며, 민감도에서 A3의 순위가 뒤집힐 수 있음을 확인했다.
- 로컬 storage calibration은 Windows와 동일 물리 호스트 위의 독립 Ubuntu VM
  임시 파일시스템으로 확장했지만, 물리 하드웨어 복제나 운영 object storage
  성능을 대표하지 않는다. Windows/Linux 지연은 pooled estimate로 사용하지 않는다.
- Exact oracle은 N≤8의 고정된 선택·rotation 조건에서만 순서를 검증하며,
  full-scale 전역 최적성을 증명하지 않는다.
- Workload-scale 결과의 wall time은 단일 호스트 구현 비용이며 운영 처리량이 아니다.
  A3 동치성 회귀는 `N=1000`에서 원래 adaptive selector와 비교했다.
- Independent workload profiles는 합성 가정 시나리오이며 실제 보험 원장 분포의 추정치가 아니다.
- 30개 seed는 같은 합성 원장 생성모형과 호스트를 공유한다.
- Ubuntu storage 재실행은 독립 실행환경 검증이지 독립 물리 하드웨어 검증이 아니다.
- P5/P10/P30과 만료 제외는 법률 판단이 아닌 정책 모델이다.
- Crypto-Shredding 결과는 통제된 DEK 참조 제거와 상태전이 감사 기록이지,
  외부 백업 전체의 삭제 증명이나 수학적 삭제 증명이 아니다.

## 투고용 주장 문장

> The study provides an artifact-grounded, policy-aware simulation and local
> cryptographic validation of DEK-only migration for synthetic long-retention
> records. It does not claim production KMS performance, legal validity of
> retention policies, retroactive protection against harvested copies, or
> universal deletion proof.
