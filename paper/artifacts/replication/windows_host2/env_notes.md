# M0 환경 점검

생성 시각: `2026-12-06T07:52:44.228940Z`

## 판정

- 선택 백엔드: **`native`**
- native `cryptography` ML-KEM-768 왕복: **`가능`**
- `kyber-py` 폴백 왕복: **`통과`**
- `kyber-py` 버전: `1.2.0` (요구 버전 `1.2.0`)
- AES-256-GCM 왕복: **`통과`**
- X25519 왕복: **`통과`**
- Foundry `forge`: `forge Version: 1.10.1
Commit SHA: 7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378
Build Timestamp: 2026-11-26T18:58:16.215539000Z (1795719496)
Build Profile: build`
- Foundry `anvil`: `anvil Version: 1.10.1
Commit SHA: 7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378
Build Timestamp: 2026-11-26T18:58:16.215539000Z (1795719496)
Build Profile: build`
- 측정 시작 전 Git dirty: `false`

## 환경

| 항목 | 값 |
| --- | --- |
| Python | `3.13.4` (`CPython`) |
| OS | `Windows-11-10.0.26200-SP0` |
| CPU | `AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD` |
| CPU 논리 코어 | `16` |
| RAM (GiB) | `13.841` |
| TEMP | `C:\Users\Public\Documents\ESTsoft\CreatorTemp` |
| cryptography | `51.0.1` |

## 재현성·범위

이 점검은 합성 바이트열만 사용했으며 DEK, 개인키, 공유 비밀, 평문을
파일·로그·JSON에 저장하지 않았다. `cryptography` native ML-KEM이 제공되지
않는 환경에서는 `kyber-py==1.2.0`를 1급 폴백으로 사용한다.
Hybrid의 X25519+ML-KEM 결합은 연구용 HKDF-SHA256 구성으로, 표준화 상태는
`PLAN.md` V6 검증 대상으로 남긴다.
