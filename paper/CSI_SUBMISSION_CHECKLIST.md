# Computer Standards & Interfaces (Elsevier) 투고 체크리스트

- **저널:** *Computer Standards & Interfaces* (ISSN 0920-5489, 2026 JCR Q1, IF 4.48)
- **출판 방식:** **Subscription (구독형 선택 → 게재료 $0)**
- **예상 일정:** 1차 심사 약 75일(커뮤니티 체감 6~12주) · 게재 확정 평균 179일

## Editorial Manager 업로드 파일 목록

1. **Cover Letter:** `paper/CSI_COVER_LETTER.md` (이메일·ORCID·공동저자만 채워 복붙)
2. **Highlights (별도 입력/업로드, 각 줄 85자 이하 검증 완료):**
   - `DEK-only ML-KEM-768 re-wrapping closes HNDL exposure without payload re-encryption.` (82자)
   - `AWS S3 DEK re-wrapping stays O(1) at 4 MiB, achieving 1.78x-1.91x speedup.` (74자)
   - `Single AWS KMS ReEncrypt cuts round-trip latency in half (124.6 vs 244.5 ms).` (77자)
   - `We prove WSPT is globally optimal in single-bottleneck migration regimes.` (73자)
   - `Anvil EVM registry audits migration and shredding at stable gas cost.` (69자)
3. **Manuscript (`.docx`):** `paper/manuscript_CSI_v1.docx` (본문 + 표 + Highlights + CRediT + 이해상충 + 생성형 AI 선언 + Data Availability + 참고문헌 포함)
4. **Title Page (별도 분리 요구 시):** `manuscript_CSI_v1.docx` 첫 페이지의 제목·저자·소속·ORCID·교신저자 이메일만 분리 저장

## 제출 직전 최종 확인 (저자 입력 필요)

- [x] 단독 저자(`Jong-Jae Lee`, `leeyonsei78@gmail.com`, ORCID `0009-0001-2693-1482`) 확정 및 문구 정리 완료
- [ ] `manuscript_CSI_v1.docx`를 Word에서 열어 표/수식 줄바꿈 확인
- [ ] Editorial Manager 제출 단계에서 **Publish as Subscription (No APC / $0)** 선택
- [ ] `experiment/aws-kms-s3-q1` 브랜치를 `main`에 머지하고(또는 공개 유지) Data Availability URL 확인
