# 검증된 참고문헌 목록 (references_verified.md)

> 대상 원고: `leeyonsei78/open_insurance_pqc_hndl` — DEK-only PQC 재래핑과 보존기한 인지형 이관, 온체인 Crypto-Shredding
> 작성일: 2026-12-05 (KST)
> 기준 커밋: `939962d` ("M4: add artifact-grounded English draft and Korean summary")
> 검증 원칙: `web_search`/`web_fetch`로 1차 페이지(NIST CSRC, IETF Datatracker, arXiv, DOI/출판사, EUR-Lex·EDPB, 국가법령정보센터, BIS, 금융보안원, KIRI)를 직접 열어 **존재와 서지 정보를 확인한 문헌만** 수록했다. 기억·추측으로 만든 항목은 없다.

## 요약

| 구분 | 편수 | 번호 |
| --- | --- | --- |
| 1. NIST PQC 표준·KEM·전환 정책·KMS | 7 | [1]–[7] |
| 2. HNDL 위협모형·엔터프라이즈 재래핑 선행연구 | 7 | [8]–[14] |
| 3. 온체인 Crypto-Shredding·GDPR/개인정보 파기 | 7 | [15]–[21] |
| 4. 보험 장기보존·인슈어테크·금융권 PQC 전환 | 7 | [22]–[28] |
| **합계** | **28** | |

검증 태그의 뜻

- `원문확인` — 해당 문헌의 1차 페이지(출판사·표준기관·법령 원문)를 열어 제목·저자·발행일·식별자를 대조함.
- `원문확인(조문)` — 법령 조문 텍스트를 국가법령정보센터 화면에서 직접 확인함.
- `부분확인` — 문헌은 실재하고 서지는 확인했으나, 인용하려는 세부 수치·주장은 원문 해당 부분을 아직 대조하지 못함. 본문 인용 시 각 항목의 "주의"를 따른다.

---

## 1. NIST PQC 표준·KEM·전환 정책·KMS 봉투 암호화

### [1] NIST FIPS 203 — ML-KEM 표준
- **서지**: National Institute of Standards and Technology (2024). *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. Federal Information Processing Standards Publication 203. Gaithersburg, MD: NIST. 발행 2024-08-13. https://doi.org/10.6028/NIST.FIPS.203 · https://csrc.nist.gov/pubs/fips/203/final
- **검증**: `원문확인` (CSRC 간행물 페이지, 2026-12-05). 초록에서 ML-KEM-512/768/1024 세 파라미터 집합과 MLWE 기반 보안 가정 확인.
- **인용 위치/비교**: §1.1·RQ1의 기준 알고리즘. 본 논문이 DEK를 래핑하는 `ML-KEM-768`의 규격 근거. RQ1의 5개 래핑 체계 중 ML-KEM 단독·Hybrid 두 계열이 이 표준에 의존한다.
- **주의**: CSRC 페이지에 2025-11-17 자 "향후 개정에서 수정될 사항(errata)" 예고가 있다. 키·암호문 바이트 수를 본문 표로 확정 인용할 때는 FIPS 203 원문 표를 다시 대조할 것(V5 항목 참조).

### [2] NIST IR 8547 — PQC 전환 계획(최종본)
- **서지**: Moody, D., Perlner, R., Regenscheid, A., Robinson, A., & Cooper, D. (2026). *Transition to Post-Quantum Cryptography Standards*. NIST Internal Report 8547 (Final). 발행 2026-10-27. https://doi.org/10.6028/NIST.IR.8547 · https://csrc.nist.gov/pubs/ir/8547/final
- **검증**: `원문확인`. 최종본 페이지에서 저자 5인, 발행 연월(2026-10), 초안(2024-11-12)과 최종(2026-10-27) 이력, DOI 확인. 초록이 EO 14412·OMB M-26-15를 근거로 든다는 점도 확인.
- **인용 위치/비교**: §1.1(전환 정책 배경), §5.5(한계 — 전환 일정은 기관 정책에 의존). 본 논문의 "일괄 vs 차등" 문제는 NIST 전환 계획이 다루지 않는 **순서(ordering)** 문제임을 차별점으로 쓸 수 있다.
- **주의**: 계획서(PLAN.md)에는 초안(2024) 기준으로 적힌 부분이 있을 수 있다. 인용 시 **최종본(2026)** 을 기준으로 연도·DOI를 통일할 것.

### [3] NIST SP 800-227 — KEM 권고
- **서지**: Alagic, G., Barker, E., Chen, L., Moody, D., Robinson, A., Silberg, H., & Waller, N. (2025). *Recommendations for Key-Encapsulation Mechanisms*. NIST Special Publication 800-227. 발행 2025-09-18. https://doi.org/10.6028/NIST.SP.800-227
- **검증**: `원문확인`. 초안(2025-01-07)·최종(2025-09-18) 이력과 저자 7인 확인.
- **인용 위치/비교**: §2.1·RQ1. KEM을 "키 설정 수단"으로 정의하고 사용 권고를 주는 문서로, 본 논문의 래핑 계층 설명(KEK=KEM, DEK=AES-GCM)의 표준 용어 근거.
- **주의**: 이 문서는 KEM 일반 권고이며 보험·장기보존 맥락은 없다. 정책적 함의는 본 논문의 기여로 남겨야 한다.

### [4] NIST SP 800-38D — AES-GCM
- **서지**: Dworkin, M. (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. NIST Special Publication 800-38D. 발행 2007-11-28. https://doi.org/10.6028/NIST.SP.800-38D
- **검증**: `원문확인`. 발행일·저자·초록 확인. 2024-03-06 자로 개정 예고(Planning Note)가 붙어 있음도 확인.
- **인용 위치/비교**: §2.1·RQ1의 payload 암호(AES-256-GCM)와 DEK 래핑 구조 설명. 본 논문이 "payload 재암호화 없이 DEK만 재래핑"한다는 전제의 대칭키 계층 근거.
- **주의**: GCM은 양자 공격에 대해 키 길이 절반(128비트) 수준으로 평가되는 것이 통설이나, 이는 SP 800-38D가 아니라 별도 문헌(예: [6] AWS KMS 문서의 ETSI 인용)에서 다룬다. 본문에서 "GCM이 양자내성"이라고 단정하지 말고 "AES-256의 유효 강도"로 서술할 것.

### [5] X-Wing — X25519 + ML-KEM-768 하이브리드 KEM
- **서지**: Connolly, D., Schwabe, P., & Westerbaan, B. E. (2026). *X-Wing: general-purpose hybrid post-quantum KEM*. Internet-Draft draft-connolly-cfrg-xwing-kem-11, 2026-09-23 (Expires 2027-03-27). IETF Crypto Forum Research Group (individual submission). https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- **검증**: `원문확인`. Datatracker 페이지에서 저자 3인, 개정번호 -11, 날짜, "Active Internet-Draft (individual)", RFC 미지정 상태 확인. 초록이 "X25519와 ML-KEM-768 위의 PQ/T 하이브리드 KEM"임을 명시.
- **인용 위치/비교**: §2.1·RQ1의 Hybrid 구성. 본 논문 M1의 로컬 하이브리드(X25519+ML-KEM-768+HKDF-SHA256)가 **표준화된 결합 방식과 동일하지 않을 수 있음**을 밝히는 근거로 쓴다.
- **주의(V6 관련)**: X-Wing은 2026-12-05 기준 **RFC가 아닌 개별 인터넷드래프트**다. "표준"이라고 쓰지 말고 "인터넷드래프트(개별 제출)"로 표기할 것. TLS 1.3의 `X25519MLKEM768` 그룹명은 [6]의 배포 문서에서 확인되지만, 그 규격 문서(draft-ietf-tls-ecdhe-mlkem) 자체는 이번에 대조하지 않았다.

### [6] AWS KMS — 하이브리드 PQC TLS 운영 문서
- **서지**: Amazon Web Services. *Using hybrid post-quantum TLS with AWS KMS*. AWS KMS Developer Guide. https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html (2026-12-05 열람)
- **검증**: `원문확인`. 본문에서 (i) 2024-08 NIST PQC 표준 확정, (ii) ECDH+ML-KEM 하이브리드 키 교환 지원, (iii) CloudTrail `tlsDetails.keyExchange`에 `X25519MLKEM768`로 표시, (iv) 저장 데이터는 256비트 AES-GCM이며 TLS 하이브리드는 전송 구간에만 적용, (v) "harvest now, decrypt later" 위협을 명시한 점 확인.
- **인용 위치/비교**: §1.1·§2.1. "전송 구간 PQC 전환은 이미 상용 배포되었으나, **저장 데이터의 KEK 래핑 계층**은 별개 문제"라는 본 논문의 문제 설정을 뒷받침하는 산업 사례.
- **주의**: 벤더 문서이므로 성능·보증 수치는 인용하지 않는다. "AWS가 그렇게 한다"는 사실 이상으로 일반화하지 말 것.

### [7] AWS KMS — 봉투 암호화와 ML-KEM 키
- **서지**: Amazon Web Services. *AWS KMS cryptography essentials* (봉투 암호화 절) https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html · *Post-quantum keys in AWS KMS* https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html (2026-12-05 열람)
- **검증**: `원문확인`. 봉투 암호화의 정의(데이터 키로 평문 암호화 → 데이터 키를 상위 키로 암호화), "같은 데이터를 여러 키로 암호화할 때 원문 재암호화 대신 데이터 키만 재암호화한다"는 이점, ML-KEM 키 스펙 `ML_KEM_512/768/1024`, FIPS 140-3 Level 3 HSM 보관, 32바이트 공유 비밀 확인.
- **인용 위치/비교**: §2.1·RQ1의 **DEK-only 재래핑 타당성** 근거. "payload를 다시 쓰지 않고 데이터 키만 다시 감싼다"는 본 논문의 비용 구조가 산업 표준 봉투 암호화 관행과 같은 방향임을 보인다.
- **주의**: AWS의 "재암호화 불필요" 서술은 스토리지 재작성 비용을 줄인다는 뜻이지, **이미 유출된 과거 암호문의 노출을 되돌린다는 뜻이 아니다**. §4.5의 한계 문장과 함께 인용할 것.

---

## 2. HNDL 위협모형과 엔터프라이즈 DB·클라우드 키 재래핑 선행연구

### [8] Mosca (2018) — Mosca 불등식
- **서지**: Mosca, M. (2018). Cybersecurity in an Era with Quantum Computers: Will We Be Ready? *IEEE Security & Privacy*, 16(5), 38–41. https://doi.org/10.1109/MSP.2018.3761723 (동명의 2015년 IACR ePrint 2015/1075가 원형)
- **검증**: `원문확인` — DOI/Crossref 레코드(권 16, 호 5, pp. 38–41, 2018-09)와 초록("보안 유효기간 x, 전환기간 y, 양자 도래 z")을 검색 결과 및 레코드 페이지에서 대조. IEEE Xplore 원문 페이지는 403으로 직접 열지 못함.
- **인용 위치/비교**: §2.1 위협모형, RQ2·RQ5의 노출 창 정의(x + y > z). 본 논문의 "보존기한 가중 노출일" 지표는 Mosca의 x를 **레코드별 잔여 보존연수**로 이산화한 것이라고 설명하면 계보가 분명해진다.
- **주의**: 2018년 논문의 Q-day 확률 추정치를 현재 사실처럼 인용하지 말 것. 불등식의 구조만 가져온다.

### [9] Baradziej (2026) — HNDL 횡단 스코핑 리뷰
- **서지**: Baradziej, S. (2026). Harvest Now, Decrypt Later as a Cross-sector Threat: A Scoping Review of Data-confidentiality Lifetimes Against Post-quantum Migration Readiness. *International Journal of Computational Intelligence Systems*. 온라인 공개 2026-08-20 (Open Access). https://doi.org/10.1007/s44196-026-01526-2
- **검증**: `원문확인`. Springer 문서 페이지에서 저자·발행일·초록 확인. 42개 문헌을 Arksey & O'Malley/JBI/PRISMA-ScR로 charting, 국가안보·건강·유전체·생체·법률 통신은 "수십 년 또는 사실상 영구", **금융 기록은 "수년~수십 년"**, 금융 부문 전환 준비는 "부분적(partial)"이라는 결론 확인.
- **인용 위치/비교**: §1.1(보험=금융 기록의 보존 지평), RQ5(정책적 제외의 근거). 본 논문이 P5/P10/P30 등급을 두는 이유를 "금융 기록의 문서화된 기밀 지평이 수년~수십 년"이라는 리뷰 결과로 받쳐 준다.
- **주의**: 이 리뷰의 노출 평가는 "측정이 아닌 추론(reasoned inferences)"이라고 저자가 스스로 밝힌다. 본문에서도 추론임을 유지할 것.

### [10] Blanco-Romero et al. (2026) — HNDL의 경제성
- **서지**: Blanco-Romero, J., Almenares Mendoza, F., García Rubio, C., Campo, C., & Díaz Sánchez, D. (2026). *On the Practical Feasibility of Harvest-Now, Decrypt-Later Attacks*. arXiv:2603.01091 (2026-03). https://arxiv.org/abs/2603.01091
- **검증**: `원문확인` (arXiv 초록·서론). TLS 1.2/1.3, QUIC, SSH 대상 오픈소스 테스트베드, 저장 비용과 양자 연산 비용의 두 축, "rekeying과 키 교환 파라미터 확대가 가장 강한 방어 레버"라는 결론 확인.
- **인용 위치/비교**: §2.1, RQ2. "재키잉(주기적 키 교체)이 공격자 비용을 높인다"는 결과는 본 논문의 **만료 전 재래핑 우선순위**와 같은 방향이지만, 대상이 **전송 구간 세션 키**이고 본 논문은 **저장 데이터 DEK**라는 차이를 명시해야 한다.
- **주의**: arXiv 프리프린트다(피어리뷰 여부 미확인). "프리프린트"로 표기할 것.

### [11] Lingala et al. (2026) — 객체 스토리지에서 per-object ML-KEM 벤치마크 (arXiv:2610.21457)
- **서지**: Lingala, R. R., Gangadhara Rao, K., Srujan, P., Manocha, S., & Venkat, V. (2026). *Benchmarking Post-Quantum Key Encapsulation in S3-Compatible Object Storage under Client Concurrency*. arXiv:2610.21457, 공개 2026-10-15. https://arxiv.org/abs/2610.21457
- **검증**: `원문확인` (arXiv HTML 전문 초록·서론). ML-KEM-768을 X25519와 비교, 1–500 동시 워커, 사전등록 실험·동등성 검정, 주요 클라이언트에서 처리량 손실 4.0–4.9%(CPU 포화 시에만), **객체당 1,056바이트 추가 저장**, ML-KEM-768 암호문 1,088바이트, S3 사용자 메타데이터 2KB 한도와의 비교 확인.
- **인용 위치/비교**: §1.2 선행연구 표의 "PQC 재래핑 벤치마크" 행, RQ1·RQ3. 본 논문과 가장 가까운 **실측** 연구지만 측정 대상이 다르다: 이들은 **객체당 KEM(클라이언트 측 봉투 암호화)의 처리량·저장 오버헤드**, 본 논문은 **보험 원장 레코드의 DEK 재래핑 지연·바이트·시뮬레이션 병목·온체인 가스**다.
- **주의(중요)**: 계획서에 이 arXiv ID가 "HNDL 대응 재래핑 정책" 연구로 적혀 있었으나, 실제 논문은 **객체 스토리지 성능 벤치마크**다. 인용 시 성격을 정확히 쓰고, "이관 순서 정책"의 선행으로 오인하지 말 것. 프리프린트 표기 필요.

### [12] Razzaq (2026) — 엔터프라이즈 DB 장기 데이터 보호를 위한 PQC 봉투 암호화 (V1 해소)
- **서지**: Razzaq, H. H. (2026). Post-Quantum Lattice-Based Cryptographic Schemes for Long-Term Data-at-Rest Protection in Enterprise Database Systems. *STAP Journal of Security Risk Management*, Vol. 2026, No. 1. 발행 2026-11-03. https://doi.org/10.63180/jsrm.thestap.2026.1.9
- **검증**: `원문확인` — DOI 해석 페이지에서 제목·저자·발행일(2026/11/03)·초록·참고문헌 목록 확인.
- **인용 위치/비교**: §1.2 표 1행("PQC 재래핑 벤치마크")의 핵심 선행. TDE의 KEK 래핑을 하이브리드 ML-KEM 결합기로 교체, ML-DSA/FN-DSA 서명 감사로그, 해시 체인, 암호 민첩성, 노출 인지형 이관 스케줄링을 제안. **분석적 성능모델**로 하이브리드 재래핑당 지연 +9%(최고 보안수준 +12%), 1,000만 키 재래핑을 512 워커로 10시간+ → 90초 미만, Mosca 불등식 기준 잔여 노출 41–57년, "비용보다 키 관리가 핵심" 결론.
- **주의(중요)**: 이 논문은 **실측이 아니라 해석적 모델**이다. 본 논문 M1의 실측 지연·바이트, M2의 시뮬레이션, M3의 가스 실측과 나란히 놓을 때 "모델 vs 실측" 차이를 명시하지 않으면 과대 비교가 된다. 또한 저널(Stap)의 심사 수준·인용 지수는 별도 확인이 필요하다.

### [13] Naranjo Cordero et al. (2026) — 양자 보안 정책 SLR
- **서지**: Naranjo Cordero, J., Martinez Monterrubio, S. M., & Torralba Elipe, G. (2026). Security policies in quantum computing: a systematic review of literature. *Discover Computing* (Open Access). 온라인 공개 2026-09-26. https://doi.org/10.1007/s10791-026-10596-x
- **검증**: `원문확인`. Springer 문서 페이지에서 저자 3인·ORCID·발행일·초록 확인. 2015–2025년 56편 SLR, **거버넌스·보안 정책을 명시적으로 다룬 논문은 16.1%**뿐, 기술 연구와 정책 연구의 격차, 성숙도 분류와 사회기술적 거버넌스 프레임 제안.
- **인용 위치/비교**: §1.2·§5.4. 본 논문의 "온체인 감사 증거 + 보존정책"이 **거버넌스 공백**을 메우는 사례임을 주장하는 근거.
- **주의**: 계획서에 "2026.10"으로 적혀 있었으나 실제 온라인 공개일은 2026-09-26이다. 연도·월 표기를 정정할 것. 권·호·페이지는 미확인.

### [14] BIS Project Leap Phase 2 (2025) — 결제시스템 PQC 실증
- **서지**: BIS Innovation Hub Eurosystem Centre, Banca d'Italia, Banque de France, Deutsche Bundesbank, Nexi-Colt, & Swift (2025). *Project Leap phase 2: quantum-proofing payment systems*. Bank for International Settlements, 2025-12-11. https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems
- **검증**: `원문확인` (BIS 간행물 페이지 및 BIS Project Leap 개요 페이지). 운영 중 결제시스템에서 전통 전자서명을 PQC로 교체해 유동성 이체를 수행, 모든 시나리오 성공, **전통 알고리즘과 PQC 간 유의한 성능 차이**, 조직·기술 차원의 전환 난이도, 상호운용성·암호 민첩성 학습 확인.
- **인용 위치/비교**: §1.1·RQ1. "금융권에서 PQC 전환은 기능적으로 가능하지만 성능·운영 비용이 남는다"는 본 논문의 문제 설정과 정합. 본 논문은 **서명이 아니라 저장 데이터 키 래핑**을 다룬다는 차이.
- **주의**: KIRI 리포트[26]가 인용한 "서명 검증 0.0281→0.2099초(약 7.5배)" 수치는 **BIS 원문에서 직접 대조하지 못했다**. 이 수치를 쓰려면 BIS 리포트 원문 표를 확인하고, 확인 전에는 KIRI 요약을 인용처로 밝힐 것.

---

## 3. 온체인 Crypto-Shredding과 GDPR·개인정보 파기·증명

### [15] Boneh & Lipton (1996) — 키 파기로 "잊게 하는" 최초 시스템
- **서지**: Boneh, D., & Lipton, R. J. (1996). A Revocable Backup System. In *Proceedings of the 6th USENIX Security Symposium* (USENIX Security '96), San Jose, CA, July 1996. USENIX Association. https://www.usenix.org/conference/6th-usenix-security-symposium/revocable-backup-system
- **검증**: `원문확인` (USENIX 초록·서지). "블록 암호를 정보 보호가 아니라 정보를 '잊게' 하는 데 사용", 백업 테이프에 실제로 쓰지 않고 파일을 제거.
- **인용 위치/비교**: §2.1·§5.4의 계보. 본 논문의 "DEK 파기 → 복호화 불가"는 이 원리의 특수 사례이며, 기여는 **키 파기 사실의 온체인 상태·커밋먼트 기록과 가스 실측**에 있음을 분명히 한다.
- **주의**: 1996년 시스템은 단일 백업 매체 가정이다. 현대의 스냅샷·HSM export·메모리 캡처까지 커버하지 못한다는 §5.4 한계와 함께 인용.

### [16] Pavliv (2025) — SCDE: 온체인 만료 스마트 컨트랙트 (V3 해소)
- **서지**: Pavliv, A. S. (2025). Blockchain-Based Anonymization Methods with Smart Contract for Data Expiry: Toward GDPR-Compliant Lifecycle Management. *Academic Journals and Conferences* (Lviv Polytechnic National University), Vol. 10, No. 2, pp. 173–177. https://doi.org/10.23939/acps2025.02.173
- **검증**: `원문확인` — DOI/출판 페이지에서 저자, 권·호·페이지, SCDE 정의, 구성요소 확인. SCDE = **Smart Contract for Data Expiry**: 온체인 보존정책 + 오프체인 암호문 + KMS 키 파기(암호적 소거) + ZKP 기반 삭제 검증 + DID 가명화. 상태기계(Registered/Active/Expiring/Erased)와 파기 증명식 제시.
- **인용 위치/비교**: §1.2 표 2행, §5.4. **본 논문과 가장 가까운 선행**이다. 차별점은 (i) 보험 원장·보존등급(P5/P10/P30) 특화, (ii) PQC(ML-KEM/Hybrid) KEK 래핑과 재래핑 순서, (iii) 레코드 등급별 가스 실측, (iv) "증거가 증명하지 못하는 것"의 명시다.
- **주의(중요)**: 초록의 "SCDE achieves full GDPR compliance"는 **저자의 주장**이다. 본 논문이 이를 사실로 인용하면 안 되고, "저자는 GDPR 완전 준수를 주장한다"로 귀속 표기할 것.

### [17] Jayaraman & Delhibabu (2026) — TeleZK-L2 (V2 해소·성격 정정)
- **서지**: Jayaraman, P., & Delhibabu, R. (2026). TeleZK-L2: a scalable zk-SNARK framework for privacy-preserving telehealth data verification on Layer-2 blockchain. *Frontiers in Blockchain*. 발행 2026-02-18. https://doi.org/10.3389/fbloc.2026.1762781
- **검증**: `원문확인` (Frontiers 전문). Polygon zkEVM 기반 L2, 분산 prover network, Groth16, 4.6절 "Regulatory compliance: GDPR and Cryptographic Erasure"에서 **Key Shredding Protocol**: 레코드별 대칭키를 KMS에서 파기해 IPFS 암호문·온체인 CID는 남기되 복호화 불가로 만든다고 서술. HIPAA 164.312 매핑, 초당 260 TPS·검증비용 52% 절감 등 저자 보고 수치.
- **인용 위치/비교**: §5.4의 crypto-shredding 사례. 본 논문은 이들의 "키 파기 = 암호적 소거" 설계를 참조하되, 온체인에는 **암호문 해시·만료 시각·상태만** 두고 PQC로 DEK를 래핑하며 **가스와 복호화 불가를 실측**한다는 점이 다르다.
- **주의(중요)**: 계획서 §1.2는 TeleZK-L2를 "일괄/일반 배치 이관" 전략 연구로 분류했으나, **실제 논문은 원격의료 데이터 검증 프레임워크**이며 데이터 이관 전략을 제안하지 않는다. 표의 해당 행은 수정이 필요하다. 또한 "암호적 소거가 데이터보호 당국이 인정하는 방법"이라는 서술은 이 논문의 주장이며, 1차 규범 문서로는 [19] EDPB 가이드라인을 함께 볼 것.

### [18] Ghaly et al. (2025) — BRAINS: 삭제의 암호학적 감사 프레임워크
- **서지**: Ghaly, P., Gjermundrød, H., & Dionysiou, I. (2025). Privacy-Preserving "Right to Be Forgotten" in Configurable Blockchain Tokenization: A Cryptographic Audit Framework. *2025 IEEE International Conference on Blockchain and Distributed Systems (BRAINS)*. 발행 2025-11-18. https://doi.org/10.1109/BRAINS67003.2025.11302955
- **검증**: `원문확인` (DOI/레코드 페이지·초록). 삭제 성공의 **암호학적 증명**을 민감정보 노출 없이 생성하는 감사 메커니즘, 알고리즘과 개념증명 제시.
- **인용 위치/비교**: §5.4·RQ4의 "파기 증거" 비교군. 본 논문은 ZKP 대신 **해시 커밋먼트 + 상태 전이 + 가스**라는 최소 설계를 택하므로, ZKP 계열([18])과 해시 계열(본 논문)의 증거력·비용 차이를 논할 수 있다.
- **주의**: 학회명 약칭(BRAINS)과 정식 명칭은 DOI 레코드 기준으로 재확인할 것. 페이지 번호 미확인.

### [19] EDPB Guidelines 02/2025 (v2.0) — 블록체인상 개인정보 처리
- **서지**: European Data Protection Board (2026). *Guidelines 02/2025 on processing of personal data through blockchain technologies*, Version 2.0 (채택 2026-07-07). https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en · PDF: https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf
- **검증**: `원문확인` (PDF 본문). v1.1(2025-04-08) → v2.0(2026-07-07) 이력, "온체인에 직접 식별 가능한 개인정보 저장은 삭제·수정이 사실상 불가", "기술적 불가능은 GDPR 미준수의 정당한 사유가 아님", **오프체인 저장 권고(Rec. 2)**, **보존기간 종료 시 삭제 또는 익명화 수단이 없으면 온체인에 개인정보를 저장하지 말 것(Rec. 11, §120)**, 식별자(메타데이터)도 개인정보일 수 있다는 취지 확인.
- **인용 위치/비교**: §2.1·§5.4의 **규범적 직접 근거**. 본 논문의 "온체인에는 암호문 해시·만료 시각·상태만" 설계가 EDPB 권고와 정합함을 보이고, 동시에 **해시·식별자도 개인정보가 될 수 있다**는 경고를 받아 salt/HMAC·오프체인 salt 설계의 근거로 쓴다.
- **주의**: EU 규범이다. 한국 보험사 대상 시스템에는 **직접 적용되지 않으며**, 설계 원칙의 비교 근거로만 인용해야 한다(국내 1차 근거는 [21]).

### [20] GDPR Article 17 — 삭제권(잊힐 권리)
- **서지**: Regulation (EU) 2016/679 of the European Parliament and of the Council of 27 April 2016 on the protection of natural persons with regard to the processing of personal data and on the free movement of such data (GDPR), Article 17. OJ L 119, 4.5.2016, p. 1–88. https://eur-lex.europa.eu/eli/reg/2016/679/oj
- **검증**: `원문확인(조문)` — Art. 17 전체 3개 항 텍스트를 gdpr-info.eu 미러에서 확인. EUR-Lex 원문 페이지는 이번에 타임아웃(504)으로 열지 못했다.
- **인용 위치/비교**: §5.4의 비교 규범. 파기 사유(목적 달성, 동의 철회, 법적 의무 등)와 예외(법적 청구의 성립·행사·방어) 구조가 본 논문의 "보존기한 종료 후 파기, 단 법정보존은 분리" 설계와 대응한다.
- **주의**: 인용 시 **"GDPR은 EU 정보주체에 적용"** 임을 명시. 국내 시스템의 법적 근거로 쓰지 말 것. EUR-Lex 원문 링크로 인용하려면 조문 대조를 한 번 더 할 것.

### [21] 개인정보 보호법 제21조 — 개인정보의 파기
- **서지**: 「개인정보 보호법」 [법률 제21445호, 2026. 3. 10., 일부개정, 시행 2026. 9. 11.] 제21조(개인정보의 파기). 국가법령정보센터. https://www.law.go.kr/법령/개인정보보호법 (조문: https://www.law.go.kr/lsInfoR.do?efYd=20260911&lsiSeq=283839)
- **검증**: `원문확인(조문)` — 제21조 4개 항 전문 확인. ① 보유기간 경과·목적 달성·가명정보 처리기간 경과 시 지체 없이 파기(단, 다른 법령에 따라 보존해야 하는 경우 예외), ② 파기 시 **복구 또는 재생되지 아니하도록** 조치, ③ 예외 보존 시 다른 개인정보와 **분리 저장·관리**, ④ 파기 방법·절차는 대통령령.
- **인용 위치/비교**: §5.4·RQ4의 국내 1차 법적 근거. 제21조 제2항의 "복구·재생 불가" 조치가 **암호적 소거(crypto-shredding)** 로 충족될 수 있다는 논의의 출발점. 제3항은 본 논문의 "만료 레코드 분리 보존" 설계와 대응.
- **주의**: 파기 방법의 세부 기준은 시행령·고시에 위임되어 있으나(제4항), **해당 시행령 조문은 이번에 대조하지 않았다**. "시행령상 암호적 소거가 명시적으로 인정된다"고 쓰지 말 것.

---

## 4. 보험 장기보존·인슈어테크·금융권 PQC 전환

### [22] 금융소비자 보호에 관한 법률 시행령 제26조 — 자료의 기록·유지 (V4 핵심)
- **서지**: 「금융소비자 보호에 관한 법률 시행령」 [대통령령 제36287호, 2026. 4. 28., 일부개정, 시행 2026. 4. 28.] 제26조(자료의 기록 및 유지·관리 등). 국가법령정보센터. https://www.law.go.kr/LSW/lsLinkCommonInfo.do?lspttninfSeq=166901
- **검증**: `원문확인(조문)`. ② "대통령령으로 정하는 기간" = **10년**. 다만 ①제1호(계약체결)·제2호(계약 이행) 자료는 **보장기간이 10년을 초과하는 보장성 상품이면 그 보장기간**, **계약기간이 10년을 초과하는 금융상품이면 그 계약기간**. ①제5호 내부통제 자료는 5년 이내 고시 기간.
- **인용 위치/비교**: §3의 P10/P30 등급, RQ2·RQ5. **"10년 + 보장기간"** 구조가 본 논문의 P10(일반 계약)과 P30(장기·종신) 가정의 공개 근거다. 종신·장기 보장성 상품은 보장기간이 수십 년이므로 30년+ 등급이 법령 구조와 어긋나지 않는다.
- **주의(중요)**: 법령이 "30년"이라는 숫자를 정한 것이 아니다. **30년은 보장기간을 30년으로 둔 모델링 가정**임을 본문에 유지할 것. 계획서 §3의 "보존기한 값은 공개 정책 인용 대상" 문장과 함께 쓴다.

### [23] 신용정보법 제20조의2 — 개인신용정보 보유기간
- **서지**: 「신용정보의 이용 및 보호에 관한 법률」 [법률 제21445호, 2026. 3. 10., 타법개정, 시행 2026. 9. 11.] 제20조의2(개인신용정보의 보유기간 등). 국가법령정보센터. https://law.go.kr/lsLinkCommonInfo.do?lsJoLnkSeq=1020414797
- **검증**: `원문확인(조문)`. ② 「개인정보 보호법」 제21조 제1항에도 불구하고 상거래관계 종료일부터 **최장 5년 이내**(목적 조기 달성 시 3개월 이내) 관리대상에서 삭제. 단서: 법률상 의무 이행, 급박한 생명·신체·재산 이익, 가명정보, **예금·보험금 지급**, **보험사기자 재가입 방지** 등.
- **인용 위치/비교**: §3의 P5 등급과 "보험금 지급·보험사기 방지 예외" 서술. 본 논문이 "보존기한 종료 = 기밀의무 종료(ρ=0)"라는 정책 가정을 둘 때, **예외적으로 더 길게 보존되는 정보가 있음**을 한계로 명시해야 한다.
- **주의**: [22]의 10년/보장기간과 **충돌하는 것처럼 보이는 지점**이 있다(실무에서 금소법과 신용정보법 적용 순서를 두고 해석이 있었다는 보도가 있으나, 금융위 공식 해석 문서는 이번에 확인하지 못했다). 본문에서 "충돌은 없다"고 단정하지 말고, 두 근거를 병기한 뒤 **모델 가정으로 단일화**했음을 밝힐 것.

### [24] 상법 제33조 — 상업장부 등의 보존
- **서지**: 「상법」 [법률 제21044호, 2025. 9. 9., 일부개정, 시행 2026. 9. 10.] 제33조(상업장부등의 보존). 국가법령정보센터. https://www.law.go.kr/lsLinkProc.do?joNo=003300&lsClsCd=L&lsNm=상법&mode=11
- **검증**: `원문확인(조문)`. ① 상인은 **10년간** 상업장부와 영업에 관한 중요서류 보존, 단 **전표 또는 이와 유사한 서류는 5년**. ③ 전산정보처리조직에 의한 보존 허용.
- **인용 위치/비교**: §3의 P10/P5 등급 보조 근거, 그리고 "전산 보존"이 법적으로 허용됨을 보이는 근거(제3항). 본 논문의 디지털 원장 가정을 정당화한다.
- **주의**: 상법은 "상인" 일반 규정이며 보험계약자료 보존의 특별근거는 [22]다. 우선순위를 혼동하지 말 것.

### [25] 금융보안원 (2025) — 금융권 양자컴퓨팅·PQC 전환 동향
- **서지**: 금융보안원 (2025-07-30). *금융보안원, 금융권 양자컴퓨팅 활용 및 보안 관련 연구보고서 2종 배포* [보도자료]. https://www.fsec.or.kr/bbs/detail?bbsNo=11751&menuNo=69
- **검증**: `원문확인` (보도자료 본문). 보고서 2종(① 양자컴퓨팅 개요 및 해외 금융권 활용 동향, ② **해외 금융권 양자내성암호(PQC) 전환 동향 및 시사점**), "**HNDL이 가장 현실적인 위험**", 국내 금융회사도 PQC 전환 준비를 시작해야 할 시기, FINRA·MAS·BIS Project Leap 등 해외 사례.
- **인용 위치/비교**: §1.1의 국내 금융권 맥락. 본 논문이 "보험사 장기 보존 데이터"를 HNDL의 최전선으로 놓는 문제의식의 국내 기관 근거.
- **주의**: 보도자료이며 보고서 원문(레그테크 포털)은 이번에 열지 않았다. 세부 수치·권고 문구를 인용하려면 보고서 PDF를 별도 확인할 것.

### [26] KIRI (2026) — 금융권·보험권의 PQC 전환 과제
- **서지**: 임준수 (2026-11-09). *금융권의 양자내성암호 전환 과제* (KIRI 리포트 글로벌 이슈). 보험연구원. https://kiri.or.kr/report/downloadFile.do?docId=899089
- **검증**: `원문확인` (PDF 본문). "건강정보 등 오래 민감성이 유지되는 정보는 미래 해독 시점에 노출될 수 있어 **장기 고객정보를 취급하는 보험회사와 관련성이 큼**", 보험권 동향(메이지야스다생명 2026-03 암호 이용·관리 방침, Pacific Life 2026-05 위탁업체 암호 통제 요건), G7 사이버전문가그룹 전환 참고 시점(**핵심 시스템 2030–2032, 전체 2035**), BIS 시험의 서명 검증 지연(0.0281→0.2099초, 약 7.5배 — BIS 원문 재확인 필요), "보험회사는 고객정보 보호기간과 암호 사용현황을 점검" 권고.
- **인용 위치/비교**: §1.1·§5.5·RQ2. 본 논문의 **보험 특화 문제 설정**과 Q-day 시나리오(2030~2035 참고 시점)의 실무 근거.
- **주의**: 연구기관 2차 자료다. 1차 출처(G7 보고서, BIS, 각사 발표)를 확인하지 않은 수치는 **"KIRI 리포트 인용"** 으로 귀속 표기할 것.

### [27] Dominguez Anguiano & Parte (2023) — 보험산업 블록체인 SLR
- **서지**: Dominguez Anguiano, T., & Parte, L. (2023). The state of art, opportunities and challenges of blockchain in the insurance industry: a systematic literature review. *Management Review Quarterly* (Open Access). 온라인 공개 2023-02-21. https://doi.org/10.1007/s11301-023-00328-6
- **검증**: `원문확인`. 초록·서론에서 보험산업 블록체인 연구의 SLR, STEEP(사회·기술·환경·경제·정치) 5개 전략영역으로 장애요인 분류, "보험산업은 블록체인 문헌에서 여전히 과소 대표됨" 확인.
- **인용 위치/비교**: §1.2의 보험 원장 배경과 한계. 본 논문의 "합성 보험 원장" 설정이 실제 산업 채택 격차를 반영한 **연구 범위 설정**임을 설명하는 근거.
- **주의**: 2023년 리뷰로 이후 연구(2024–2026)는 포함하지 않는다. 권·호·페이지 미확인.

### [28] Chen, Zhao & Gao (2025) — 건강보험 블록체인 리뷰
- **서지**: Chen, Y., Zhao, C., & Gao, Y. (2025). Blockchain applications in health insurance: a review of applications, challenges, and prospects. *Frontiers in Blockchain*, 발행 2025-10-27. https://doi.org/10.3389/fbloc.2025.1699290
- **검증**: `원문확인`. PRISMA 기반 74편 리뷰, 보험 생애주기(등록·청구 제출·심사·지급·데이터 관리)별 응용, 스마트컨트랙트 자동화·감사 추적, 과제로 데이터 이질성·확장성·규제 정합성.
- **인용 위치/비교**: §1.2·RQ4. "청구·심사 기록의 불변 감사 추적"이라는 기존 효익 위에, 본 논문은 **PQC 재래핑과 파기 종결**을 얹는다는 차별점을 서술.
- **주의**: 건강보험 중심이며 한국 시장·법령은 다루지 않는다. "감사 추적이 규제 준수를 단순화한다"는 서술은 저자들의 주장으로 귀속.

---

## 5. PLAN.md `TO-VERIFY` 해소 현황

| ID | 계획서 내용 | 결과 | 근거·비고 |
| --- | --- | --- | --- |
| V1 | Razzaq (2026-11) 서지 | **해소** | [12]. Haider H. Razzaq, STAP J. Security Risk Management, Vol.2026 No.1, 2026-11-03, DOI 10.63180/jsrm.thestap.2026.1.9 |
| V2 | TeleZK-L2의 이관 전략·성능 주장 | **부분 해소 + 성격 정정** | [17]. 실재 확인(2026-02-18, DOI 10.3389/fbloc.2026.1762781). 단 **이관 전략 논문이 아님** — 원격의료 zk-SNARK L2 + Key Shredding Protocol. 계획서 §1.2 표 수정 필요 |
| V3 | SCDE의 정의와 원문 | **해소** | [16]. SCDE = Smart Contract for Data Expiry (Pavliv, 2025, DOI 10.23939/acps2025.02.173) |
| V4 | 보존기한 5/10/30년+ 공개 근거 | **해소(30년은 가정임)** | [22] 금소법 시행령 §26(10년, 보장기간 초과 시 보장기간), [23] 신용정보법 §20-2(최장 5년 + 보험금·보험사기 예외), [24] 상법 §33(10년/전표 5년). "30년"은 법정 숫자가 아니라 **보장기간 가정** |
| V5 | FIPS 203 ML-KEM-768 파라미터·바이트 | **부분 해소** | [1] 표준 실재·명칭·파라미터 집합 확인. **정확한 키·암호문 바이트 수는 FIPS 203 원문 표를 아직 대조하지 않음**. 본 논문 수치는 M1 `size_table.csv` 실측값을 쓰고, 규격값 병기 시 원문 표 확인 후 기입 |
| V6 | X25519+ML-KEM-768 결합 방식 표준화 상태 | **부분 해소** | [5] X-Wing은 **개별 인터넷드래프트(-11, 2026-09-23), RFC 아님**. [6] AWS는 TLS에서 `X25519MLKEM768` 하이브리드 그룹을 운영 지원. 본 논문 로컬 결합(X25519+ML-KEM-768+HKDF-SHA256)은 X-Wing과 **동일하지 않음**을 명시 |
| V7 | `cryptography` ML-KEM 지원·Windows 휠 | 문헌 아님 | M0 `env_notes.md`·`m0_smoke.json` 실측으로 확인 |
| V8 | `kyber-py` API·버전·저장 형식 | 문헌 아님 | M0 실측으로 확인 |

---

## 6. 원고 보강 시 주의할 중복·한계 포인트

1. **Razzaq[12]와 Lingala[11]를 같은 "재래핑 벤치마크"로 묶지 말 것.** Razzaq는 TDE KEK 재래핑의 **해석적 성능모델**(+9%/+12%, 1,000만 키 90초), Lingala는 **객체 스토리지 처리량·저장 오버헤드 실측**(+1,056 B/object, CPU 포화 시 4.0–4.9% 손실)이다. 본 논문은 **합성 보험 원장 + 시뮬레이션 + 온체인 가스 실측**으로, 세 연구의 측정 대상과 방법이 모두 다르다. §1.2 표를 "측정 방법" 열로 구분하는 편이 안전하다.
2. **TeleZK-L2[17]의 위치를 정정할 것.** 이관·배치 전략 연구가 아니라 원격의료 zk-SNARK L2이며, crypto-shredding은 부속 절(Key Shredding Protocol)이다. "일괄 이관 선행"으로 인용하면 심사에서 지적받는다.
3. **SCDE[16]가 최근접 선행이다.** 차별점 4개(보험 원장·보존등급, PQC 래핑·재래핑 순서, 등급별 가스, 증거의 한계 명시)를 §1.2에서 명시적으로 대조하라. SCDE의 "full GDPR compliance"는 저자 주장으로만 인용.
4. **"삭제 증명"이라는 표현을 쓰지 말 것.** 본 논문이 남기는 것은 (i) 키 파기, (ii) 상태 전이, (iii) 해시 커밋먼트다. [18] BRAINS 같은 ZKP 기반 증명과 구분하고, EDPB[19]가 지적한 "기술적 불가능은 면책 사유가 아님"을 §5.4에 반영하라.
5. **해시도 개인정보가 될 수 있다.** EDPB[19]는 메타데이터·식별자도 개인정보일 수 있다고 본다. 본 논문의 salt/HMAC·오프체인 salt 설계는 이 지적에 대한 대응으로 서술하면 설계 정당성이 강화된다.
6. **GDPR[20]은 EU 정보주체 한정.** 한국 보험사 시스템의 1차 근거는 [21] 개인정보 보호법 제21조다. GDPR은 비교·설계 원칙 수준에서만.
7. **보존기한 수치의 지위를 혼동하지 말 것.** 10년(금소법·상법), 5년(신용정보법)은 법정. **30년은 법정 숫자가 아니라 "보장기간 10년 초과 시 보장기간" 구조를 30년으로 모델링한 가정**이다. P30 표기 옆에 각주를 유지하라.
8. **금소법–신용정보법 적용 관계**는 공식 해석 문서를 확인하지 못했다. "충돌 없음"으로 단정하지 말고, 두 근거 병기 + 단일 가정으로 모델링했음을 밝혀라.
9. **BIS 7.5배 수치는 2차 인용이다.** BIS 원문 표를 확인하기 전에는 [26] KIRI 요약을 인용처로 표기하라.
10. **Q-day 시나리오의 근거 수준.** G7 참고 시점(2030–2032/2035)은 [26]을 통해 인용 가능하나, 원 보고서(G7 Cyber Expert Group, 2026-01-12)는 이번에 대조하지 않았다. "참고 시점"이라는 표현을 유지하고 확정 일정처럼 쓰지 말 것.
11. **프리프린트·비심사 자료 구분.** [10][11]은 arXiv 프리프린트, [12]는 신생 저널, [25][26]은 기관 보고서/보도자료, [6][7]은 벤더 문서다. 각주에 자료 유형을 표기해 근거 강도를 드러내라.
12. **날짜·서지 정정 2건**: Naranjo Cordero[13]는 2026-09-26(계획서의 "2026.10" 아님), NIST IR 8547[2]은 **최종본 2026-10-27**(계획서가 초안 2024 기준일 수 있음).

### 보류(검증 미완료 — 인용 금지)

| 후보 | 상태 | 사유 |
| --- | --- | --- |
| Roy, H. (2026). *Post-quantum Key Management for Long-lived Sensitive Data: Rekeying, Forward Secrecy, and HNDL Resilience*. SSRN. DOI 10.2139/ssrn.7352502 | **미확인** | 검색 결과에 서지·초록만 확인. SSRN 원문 페이지를 열지 못해 수록 보류 |
| Ebong, L. A., & Fischer, G. (2025). Cloud Security Using Crypto-Shredding For Secure Data Deletion. *GJPAS* 31(4). DOI 10.4314/gjpas.v31i4.6 | **미확인** | DOI/저널 페이지가 403·타임아웃. 초록만 검색 결과로 확인되어 수록 보류 |
| Darwish, M. A., Markatou, E. A., & Smaragdakis, G. (2025). Provable Co-Owned Data Deletion… ACM. DOI 10.1145/3722041.3723104 | **미확인** | DOI 페이지 타임아웃. 수록 보류(필요 시 재시도) |
| G7 Cyber Expert Group (2026-01-12). *Advancing a Coordinated Roadmap for the Transition to Post-Quantum Cryptography in the Financial Sector* | **미확인** | [26]의 각주로만 확인. 원문 미대조 |
| FIPS 203의 정확한 ML-KEM-768 키·암호문 바이트 수 | **미확인** | 표준 원문 표 미대조(V5). M1 실측값으로 대체 |

---

## 7. 검증 로그 (2026-12-05, KST)

직접 열어 확인한 1차 페이지:

- NIST CSRC: `csrc.nist.gov/pubs/fips/203/final`, `/pubs/ir/8547/final`, `/pubs/ir/8547/ipd`, `/pubs/sp/800/38/d/final`, `/pubs/sp/800/227/final`
- IETF: `datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/`
- arXiv: `arxiv.org/abs/2610.21457`, `arxiv.org/abs/2603.01091`
- DOI/출판사: `doi.org/10.63180/jsrm.thestap.2026.1.9`, `doi.org/10.23939/acps2025.02.173`, `link.springer.com/article/10.1007/s44196-026-01526-2`, `link.springer.com/article/10.1007/s10791-026-10596-x`, `link.springer.com/article/10.1007/s11301-023-00328-6`, `frontiersin.org/.../10.3389/fbloc.2026.1762781`, `frontiersin.org/.../10.3389/fbloc.2025.1699290`
- 규범·정책: `edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf`, `gdpr-info.eu/art-17-gdpr/`, `law.go.kr` (개인정보 보호법 §21, 금소법 시행령 §26, 신용정보법 §20-2, 상법 §33), `bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems`, `fsec.or.kr/bbs/detail?bbsNo=11751&menuNo=69`, `kiri.or.kr/report/downloadFile.do?docId=899089`
- 산업 문서: `docs.aws.amazon.com/kms/latest/developerguide/pqtls.html`, `/kms-cryptography.html`, `/pqkeys.html`
- 기타: `usenix.org/conference/6th-usenix-security-symposium/revocable-backup-system`

열지 못한 페이지(대체 경로로 서지 확인): IEEE Xplore 원문([8], 403), EUR-Lex 원문([20], 504), ACM DOI([보류]), GJPAS DOI([보류]).
