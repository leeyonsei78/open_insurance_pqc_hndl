# Computer Standards & Interfaces (Elsevier) 투고 체크리스트 — r1

- **저널:** *Computer Standards & Interfaces* (ISSN 0920-5489)
- **지표(2026-12-16 확인):** SJR 2025 1.021, Computer Science Applications · Hardware and Architecture · Software · Law 4개 분야 Q1(SCImago). Elsevier 저널 페이지 표기 IF 4.6, 5년 IF 4.2. JCR 분야별 사분위(Software Engineering Q1, Hardware & Architecture Q2)는 제3자 사이트(LetPub) 기준이라 투고 전 JCR에서 직접 확인.
- **출판 방식:** Subscription 선택 시 게재료 없음. 오픈액세스를 고르면 APC가 발생하므로 제출 단계에서 Subscription 선택.
- **심사 기간:** 공식 수치를 확인하지 못했다. v1 체크리스트의 "1차 심사 약 75일 · 게재 확정 평균 179일"과 "IF 4.48"은 출처를 찾지 못해 삭제했다. LetPub은 "6–12주"로 표기(제3자 정보).

## Editorial Manager 업로드 파일 목록

1. **Cover Letter:** `paper/CSI_COVER_LETTER_r1.md`
2. **Highlights (각 줄 85자 이하):**
   - `DEK-only ML-KEM-768 re-wrapping narrows future HNDL exposure without re-encryption.` (83자)
   - `AWS S3 DEK-only re-wrapping stays flat from 4 KiB to 4 MiB, 1.78x-1.91x faster.` (79자)
   - `One AWS KMS ReEncrypt call halves KMS latency versus two calls (124.6 vs 244.5 ms).` (83자)
   - `By Smith's WSPT rule, migration order is optimal when one stage is the bottleneck.` (82자)
   - `Anvil EVM registry audits migration and shredding at stable gas cost.` (69자)
3. **Manuscript (`.docx`):** `paper/manuscript_CSI_r1.docx` (원본: `paper/draft_en_r1.md`)
4. **Title Page (별도 요구 시):** 제목·저자·소속(Independent Researcher, Seoul, Republic of Korea)·ORCID·교신 이메일만 분리

## r1에서 바뀐 점

- 소속을 Independent Researcher로 변경, 학교 관련 표기 삭제
- WSPT "증명" 표현을 Smith 규칙(1956) 적용으로 수정, 단일 병목 축약 조건을 명시
- 결과 4.1–4.19를 본문 4.1–4.10과 부록 A.1–A.9로 재구성(수치 변경 없음)
- 관련 연구에 동료심사 문헌 등 10편 추가([29]–[38])
- 5.5절 중복 문장 삭제, 실클라우드 검증 규모 한계와 대규모 검증에 필요한 조건 추가
- Data availability를 공개 저장소 링크로 수정(저장소 공개 전환 필요)
- 교신 이메일을 privat@naver.com으로 변경
- 저자 표기를 ORCID와 같은 Jongjae Lee로 통일
- 생성형 AI 선언에 사용 도구(Claude Code, Anthropic) 명시
- Funding 선언 추가(특정 연구비 없음)
- 참고문헌 [32]·[35]에 DOI 추가
- 영문 점검 40개 반영: 제목의 HNDL 풀어 쓰기, 하이라이트·초록·서론·결론 문장 다듬기, 표 23개에 번호와 제목, 표시 숫자 반올림(원값은 산출물), re-wrap 표기 통일

## 제출 직전 확인 (저자 입력 필요)

- [ ] 저장소를 공개로 전환(원고의 Data availability가 공개 저장소 링크를 가리킴). 공개 후 비로그인 브라우저에서 링크가 열리는지 확인
- [ ] (선택) 투고 시점 커밋을 Zenodo 등에 보관해 DOI를 받으면 Data availability에 추가
- [x] 교신 이메일: privat@naver.com
- [ ] `manuscript_CSI_r1.docx`를 Word에서 열어 표/수식 줄바꿈 확인
- [ ] Editorial Manager에서 **Subscription (No APC)** 선택
- [ ] 계약 코드의 상태 이름 `SHEDDED`(오타로 보임)를 `SHREDDED`로 바꿀지 결정. 바꾸면 `forge test`와 관련 산출물 재실행 필요
- [ ] 영문 교정
