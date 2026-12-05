# 장기 보험 기록의 HNDL 대응을 위한 정책 인지형 재래핑과 온체인 Crypto-Shredding

## 요약

이 연구는 장기간 보존되는 보험 기록을 대상으로, payload를 다시 암호화하지
않고 DEK만 새 래핑 체계로 옮기는 방법과 보존기한 기반 이관 순서를
측정했다. 모든 실험은 합성 원장과 로컬 암호·로컬 Anvil만 사용했으며,
사내 계약·고객·청구·민원 데이터는 사용하지 않았다.

핵심 전제는 재래핑이 과거의 수확을 되돌리지 못한다는 것이다. 공격자가
이전에 암호문과 구형 wrapped DEK를 복사했다면 그 사본은 남는다. 재래핑이
줄이는 것은 재래핑 완료 이후 새로 수확될 수 있는 **미래 노출 창**이다.
따라서 결과는 단순 재래핑 완료시간뿐 아니라 `E_u`, 보존기한 가중
노출일 `E_w`, p95 완료일로 평가했다.

M1 native ML-KEM-768의 rewrap p50은 `92.8` µs였고, 별도 실제 rewrap
calibration의 p50은 `130.75` µs였다. M2 스케줄러에는 후자의 calibration
값을 CPU service time으로 넣었다. 5개 seed(`42`--`46`) 반복에서
A0/A1/A2/A3의 평균 `E_w`는 각각 `0.0005995880047237432`,
`0.0003312187126188771`, `0.00010291275535068542`,
`9.153272493178611e-05` days였다. EDF baseline B1은
`0.0009540183561140567` days로 A0보다 개선되지 않았다.
같은 조건에서 seed `42`--`71`을 사용한 별도 30-seed robustness 실행도
동일한 arm 순서를 유지했다.

## 1. 환경과 재현성

M0 환경 점검 결과는 다음과 같다.

- Windows 11, CPython `3.13.3`
- `cryptography 51.0.1`
- native ML-KEM-768 왕복 가능
- `kyber-py 1.2.0` 폴백 왕복 통과
- AES-256-GCM·X25519 왕복 통과
- `forge`/`anvil 1.10.1`
- 논리 CPU `12`, RAM `31.838` GiB

M1은 각 조합에 대해 `1000`회 측정하고 `50`회 워밍업을 제외했다. M2는
시드 `42`의 합성 원장 `10000`건을 사용했고, QMS QPS는 `50`, `200`,
`1000`, 워커는 `1`, `4`, Q-day 시나리오는 `2030`, `2033`, `2035`,
`2040`으로 실행했다. M3는 로컬 Anvil chain ID `31337`에서 레코드 수
`1`, `100`, `1000`을 확인했다.

`run_manifest.json`의 M1·M2·M3·반복·calibration 실행은 모두
`dirty=false`이다. M2의 IO 속도 `5000000` bytes/s는 실측 하드웨어 값이
아니라 산출물에 명시된 가정 파라미터다. 반복 실험은 seed `42`, `43`,
`44`, `45`, `46`을 사용했고 연속 지표에는 95% 정규근사 구간, 제외율에는
pooled Wilson 95% 구간을 적용했다.

## 2. M1 봉투 암호화 결과

M1 size table의 payload 평문 크기는 `4104` bytes이다.

| 체계 | 백엔드 | 재래핑 p50 (µs) | 재래핑 p95 (µs) | wrapped DEK (B) | 전체 envelope (B) |
|---|---:|---:|---:|---:|---:|
| RSA-2048-OAEP | native | 546.3499999999999 | 1049.0849999999998 | 256 | 4388 |
| RSA-3072-OAEP | native | 1708.95 | 3134.8500000000004 | 384 | 4516 |
| ML-KEM-768 | native | 92.8 | 167.10999999999999 | 1148 | 5280 |
| ML-KEM-768 | python | 9143.65 | 14435.595 | 1148 | 5280 |
| Hybrid X25519+ML-KEM-768 | native | 198.9 | 379.625 | 1180 | 5312 |

native ML-KEM-768의 wrap p50/p95는 `39.0`/`83.30499999999999` µs,
unwrap p50/p95는 `55.05`/`90.3` µs였다. Hybrid의 wrap p50/p95는
`101.4`/`205.07499999999993` µs, unwrap p50/p95는
`85.9`/`136.67499999999984` µs였다.

별도 calibration은 native ML-KEM-768 rewrap p50/p95를
`130.75`/`265.42499999999995` µs, 평균을 `153.6654` µs로 측정했다.
이는 M1 rewrap p50 대비 `1.4089439655172413` 배이며, M2 CPU service
입력에는 calibration p50을 사용했다.

native와 pure-Python 지연은 구현 언어·백엔드가 다르므로 논문에서 성능
우열로 비교하지 않는다. 바이트 표는 저장형식 비교에 사용한다. native
ML-KEM private key 저장형식은 raw seed `64` B, `kyber-py` expanded
decapsulation key는 `2400` B였다.

## 3. M2 노출 창 결과

아래는 Q-day `2033`, KMS `200` QPS, 워커 `1` 조건에서 seed `42`--`46`을
반복한 `m2_repeat_summary.csv`의 평균값이다. 연속 지표의 구간은 5개
seed에 대한 95% 정규근사 구간이며, 제외율은 pooled Wilson 구간이다.

| Arm | 평균 E_u | 평균 E_w | E_w 95% 구간 | 평균 p95 완료일 | 평균 makespan | 평균 제외율 |
|---|---:|---:|---:|---:|---:|---:|
| A0 FIFO | 5.996172473956973 | 0.0005995880047237432 | 0.0005970055825605105–0.0006021704268869758 | 0.0011391648497389795 | 0.0011991145833326424 | 0 |
| A1 차등 | 5.996172473956973 | 0.0003312187126188771 | 0.0003298849340681331–0.0003325524911696211 | 0.0011391648497389795 | 0.0011991145833326424 | 0 |
| A2 만료 제외 | 0.33867792291669013 | 0.00010291275535068542 | 0.00010252019065149317–0.00010330532004987767 | 0.00022498387369793613 | 0.0002849336072916812 | 0.76238 |
| A3 적응형+회전 | 0.36554786373380527 | 9.153272493178611e-05 | 9.085661597197506e-05–9.220883389159717e-05 | 0.00024486919467014447 | 0.0003226627133101811 | 0.76238 |
| B1 EDF | 5.996172473956973 | 0.0009540183561140567 | 0.0009535840281373277–0.0009544526840907857 | 0.0011391648497389795 | 0.0011991145833326424 | 0 |

A0의 보정 sweep `E_w/makespan` 교차검증값은
`0.5007275759655619`였다. A1은 전체 작업량을 바꾸지 않고
P30→P10→P5 순서를 적용하므로 makespan과 E_u는 이 조건에서 A0와
같지만 E_w는 낮아졌다. `hypotheses.json`의 H2 관측 상대 감소값은
`0.4461512311087882`이다. EDF만 적용한 B1은
`0.0009540183561140567` days로 A0보다 높아, 단순 만료일 정렬이
보존기한 가중 위험과 같지 않음을 보였다.

A2는 Q-day `2033` 이전 또는 같은 해에 만료되는 기록을 이관 대상에서
제외한다. 대표 seed `42`에서 제외율은 `0.7634`, KMS 작업 수는 `4732`,
E_w는 `0.00010280097097741967`였다. H3의 A1 대비 관측 상대 감소값은
`0.6908680967318104`이다.

그러나 A2는 법적 결론이 아니다. 이 결과는 “보존기한이 끝나면 기밀
의무도 끝난다”는 정책 가정에 조건부이다. 소송·감독·보류가 있거나
만료 후에도 기밀성이 필요하면 해당 기록을 제외해서는 안 된다.

A3는 A2 대상에 대해 위험/재작성 바이트 비율을 매 선택마다 다시 계산하는
적응형 순서를 적용하고 DEK 회전을 수행한다. 대표 seed `42`에서 A3의
E_w는 `9.023420284773591e-05` days였지만, payload `15730942` bytes를
포함해 총 `18447110` bytes를 다시 썼다. A2의 rewrite bytes는 `2716168`이고
payload 재작성은 `0`이었다. 즉 A3의 노출 지표 개선과 저장소 부담 증가는
동시에 기록되어야 한다.

### KMS·스토리지 부하

Q-day `2033`의 주요 부하 값은 다음과 같다.

| Arm | QPS | 워커 | KMS ops | rewrite bytes | makespan (days) | KMS 대기 p95 (ms) | KMS util (%) | IO util (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A0 | 50 | 1 | 20000 | 11480000 | 0.004671336805555084 | 0.0 | 99.107168297609 | 0.5688751460282195 |
| A0 | 200 | 1 | 20000 | 11480000 | 0.0011991145833326424 | 0.0 | 96.52183565232606 | 2.2161413465771878 |
| A0 | 1000 | 1 | 20000 | 11480000 | 0.0002731886574075531 | 0.0 | 84.73319634795405 | 9.727370940744166 |
| A0 | 50 | 4 | 20000 | 11480000 | 0.0046296338003463675 | 119.63965000003896 | 99.99990991259962 | 0.5739994828982652 |
| A0 | 200 | 4 | 20000 | 11480000 | 0.0011574115781247862 | 29.639650000021334 | 99.99963965131698 | 2.2959917263940115 |
| A0 | 1000 | 4 | 20000 | 11480000 | 0.00023148565219909098 | 5.639650000006213 | 99.99819828245514 | 11.479793162824718 |
| A2 | 200 | 1 | 4732 | 2716168 | 0.0002837105104166813 | 0.0 | 96.52183565226547 | 2.2161413465760296 |
| A3 | 200 | 1 | 4732 | 18447110 | 0.0003201247280092554 | 0.0 | 85.54246786729804 | 13.339064365338194 |
| B1 | 200 | 1 | 20000 | 11480000 | 0.0011991145833326424 | 0.0 | 96.52183565232606 | 2.2161413465771878 |

M2는 실제 native rewrap calibration과 가정된 IO rate를 넣은 결정론적
스케줄러 **시뮬레이션**이다. 따라서 위 KMS·IO 값은 실제 KMS/HSM 또는
운영 스토리지의 처리량 측정값이 아니다.

### Q-day 민감도

KMS `200` QPS, 워커 `1` 조건에서 A2/A3의 Q-day 민감도는 다음과 같다.

| Q-day | A2 대상 | A2 제외 | 제외율 | A2 E_w | A3 E_w |
|---:|---:|---:|---:|---:|---:|
| 2030 | 3599 | 6401 | 0.6401 | 0.00014116006566628668 | 0.0001329906851328778 |
| 2033 | 2366 | 7634 | 0.7634 | 0.00010280097097741967 | 9.023420284773591e-05 |
| 2035 | 1998 | 8002 | 0.8002 | 9.253258764005681e-05 | 7.80304900426026e-05 |
| 2040 | 1910 | 8090 | 0.809 | 8.55679149327322e-05 | 7.397759967791536e-05 |

Q-day는 측정한 미래 예측값이 아니라 시나리오 파라미터다. Q-day가
달라지면 A2가 제외하는 레코드 집합과 절감량도 달라진다.

## 4. M3 Crypto-Shredding 결과

`EncryptedPolicyRegistry`는 평문·키 대신 오프체인에서 계산한
HMAC-SHA256(salt, ciphertext) commitment를 저장한다. `recordMigration`은
wrapped-DEK hash와 새 KEM suite를 기록하고, `shredPolicy`는 만료되고
legal hold가 없을 때만 실행된다. 파기 시 wrapped-DEK commitment를
0으로 만들고 `SHEDDED` 상태 및 `Shredded` 이벤트를 기록한다.

Anvil gas 실측은 다음과 같다.

| 레코드 수 n | register 첫 슬롯 | register steady | recordMigration | shredPolicy |
|---:|---:|---:|---:|---:|
| 1 | 72882 | 72882 | 52120 | 31634 |
| 100 | 72882 | 72870 | 52108 | 31622 |
| 1000 | 72882 | 72882 | 52108 | 31634 |

`shred_verification.json`에는 다음이 기록되어 있다.

- 파기 전 상태 `2` (`MIGRATED`), 파기 후 상태 `3` (`SHEDDED`)
- `shred_ok=true`
- 파기 후 ciphertext commitment 확인 유지
- 통제된 DEK reference 제거 후 복호화 실패
- 만료 전 파기 거부
- legal hold 파기 거부

여기서 복호화 실패는 실제 외부 백업 전체의 삭제를 증명하지 않는다.
테스트가 확인한 것은 우리 통제 범위에서 DEK reference를 폐기한 뒤
잘못된 새 키로는 복호화되지 않았다는 사실과 온체인 상태 전이다.
온체인 이벤트는 변조 방지 감사 기록이지 수학적 삭제 증명이 아니다.
또한 ciphertext commitment가 파기 후에도 확인되는 것은 감사용 무결성
확인을 남기기 위한 설계다.

## 5. 반복 결과와 잔여 기밀성 민감도

5개 seed 반복의 `E_w` 95% 구간은 A0
`0.0005970055825605105`–`0.0006021704268869758`, A1
`0.0003298849340681331`–`0.0003325524911696211`, A2
`0.00010252019065149317`–`0.00010330532004987767`, A3
`9.085661597197506e-05`–`9.220883389159717e-05`, B1
`0.0009535840281373277`–`0.0009544526840907857`였다.

추가 robustness 실행은 동일한 스케줄러 조건에서 30개 seed(`42`--`71`)를
사용했다. 이는 독립 하드웨어 반복이나 모집단 표본이 아니라, 5개
사전등록 seed에 의존한 순위가 아닌지를 확인하는 결정론적 강건성 검사다.

| Arm | 30-seed 평균 E_w | 95% 구간 | 제외율 | Wilson 95% 구간 |
|---|---:|---:|---:|---:|
| A0 FIFO | 0.0005994410126541649 | 0.0005979761049378474–0.0006009059203704823 | 0 | 0–1.2805169358871303e-05 |
| A1 차등 | 0.000331854372659717 | 0.0003313705520299491–0.00033233819328948495 | 0 | 0–1.2805169358871303e-05 |
| A2 만료 제외 | 0.00010298410425988334 | 0.00010282296450855091–0.00010314524401121576 | 0.7616966666666667 | 0.7601687370696288–0.76321789412343 |
| A3 적응형+회전 | 9.139264448687126e-05 | 9.118028890732386e-05–9.160500006641865e-05 | 0.7616966666666667 | 0.7601687370696288–0.76321789412343 |
| B1 EDF | 0.0009533544567343652 | 0.0009529836542733964–0.0009537252591953339 | 0 | 0–1.2805169358871303e-05 |

30-seed 결과에서도 A1<A0, A2/A3<A1, B1>A0 순서가 유지된다. 다만
모든 seed가 같은 원장 생성모형·호스트를 공유하므로 외부 일반화의 증거가
아닌 강건성 확인으로 해석한다.

별도 연속형 baseline C1은 모든 레코드를 잔여 보존기간 내림차순으로
정렬한다. C1의 30-seed 평균 `E_w`는 `0.000245880038056895`,
95% 구간은 `0.00024550923559592605`–`0.00024625084051786396`였다.
A1 대비 paired 상대 감소는 `0.25907050478496674`,
95% 구간은 `0.25838718715976794`–`0.25975382241016554`였다.
C1은 사전등록 가설이나 전역 최적성 주장이 아니라, A1이 실용적 등급형
정책이지만 최적화 여지가 있음을 보이는 추가 비교군이다.

C1의 해석에는 단순화된 교환 논리를 사용한다. 모든 레코드의 처리시간이
같고 worker가 하나이며 목적함수가 잔여 보존기간 가중 완료시간의 합이면,
인접한 두 레코드에서 잔여기간이 더 긴 레코드를 먼저 두는 것이 손해가
없다. 따라서 C1은 해당 단순 목적함수의 분석적 비교기준이다. 다만 전체
M2는 KMS·IO 공유, worker 경쟁, A3 payload 재작성까지 포함하므로 C1을
전체 시뮬레이터의 전역 최적해로 주장하지 않는다.

## 6. IO 가정 민감도

기본 M2의 IO 속도 `5000000` bytes/s는 실측값이 아닌 가정이다. 같은
30개 seed에서 IO 속도를 `1`, `5`, `50`, `500` MB/s로 바꾸고 Q-day
`2033`, KMS `200` QPS, 워커 `1`을 고정했다.

| 가정 IO 속도 (MB/s) | A1 E_w | A2 E_w | A3 E_w | C1 E_w | A3 IO 이용률 (%) |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.0003612718205114781 | 0.00011211319751949828 | 0.00012328102177990716 | 0.000267676234802332 | 43.63004789174114 |
| 5 | 0.000331854372659717 | 0.00010298410425988334 | 9.139264448687126e-05 | 0.000245880038056895 | 13.406519240576317 |
| 50 | 0.0003252354468931039 | 0.00010093005827646792 | 8.421775959593842e-05 | 0.00024097589378918976 | 1.5246946269121022 |
| 500 | 0.00032457355431644565 | 0.0001007246536781255 | 8.35002711068453e-05 | 0.0002404854793624154 | 0.15459180855292717 |

핵심 결과는 조건부이다. 5 MB/s에서는 A3가 A2보다 낮지만, 1 MB/s에서는
payload 재작성 부담 때문에 A3가 A2보다 높다. 따라서 A3는 항상 우월한
정책이 아니라 저장장치 처리량에 의존하는 최적화다. A1·A2·C1의 상대
순서는 네 IO 시나리오에서 유지됐다. 전체 구간은
`m2_io_sensitivity_summary.csv`에 기록했다.

### 6.1 합성 envelope 로컬 저장소 calibration

native M1 artifact의 envelope 크기를 사용해 합성 ciphertext와 wrapped-DEK
바이트만으로 Windows 임시 파일시스템의 실제 파일 연산을 별도 측정했다.
DEK-only 연산은 wrapped-DEK 영역만 in-place로 쓰고, rotation은 전체
envelope을 임시 파일에 쓴 뒤 atomic replace했다. 각 연산은 워밍업 50회
후 1,000회 측정했으며 `fsync`를 사용했다.

| 연산 | 논리 재작성 바이트 | 파일 쓰기 바이트 | p50 (µs) | p95 (µs) | p50 기준 논리 처리량 (MiB/s) |
|---|---:|---:|---:|---:|---:|
| DEK-only in-place | 1148 | 1148 | 3968.8500000000004 | 5010.110000000001 | 0.2758527319587223 |
| Payload rotation + atomic replace | 5280 | 5280 | 3855.55 | 4609.084999999999 | 1.3060135105562112 |

이는 해당 호스트의 임시 파일시스템·buffering·`fsync` 동작을 측정한
것이며, 운영 object storage나 KMS benchmark가 아니다. 따라서 M2의
가정 IO 속도를 대체하지 않고, 두 저장 경로가 서로 다른 write footprint를
갖는지 확인하는 host-specific calibration으로 해석한다.

### 6.2 End-to-end envelope 저장소 benchmark

byte-level calibration을 실제 `seal`, `rewrap`, `rotate`,
`open_envelope` 경로를 호출하는 end-to-end benchmark로 보완했다.
RSA-3072-OAEP, native ML-KEM-768, local X25519+ML-KEM hybrid와
synthetic plaintext `4096`, `262144` bytes를 조합했고, 18개 조건마다
워밍업 50회 후 1,000회, `fsync`, 사후 복호화 검증을 수행했다.

아래는 native ML-KEM 행이다. 전체 suite 비교는
`m1_storage_e2e.csv`에 있다.

| 연산 | Payload bytes | p50 (µs) | p95 (µs) | 파일 쓰기 바이트 | 검증 |
|---|---:|---:|---:|---:|---|
| Seal + atomic write | 4096 | 4189.85 | 5405.9 | 5321 | true |
| DEK-only rewrap in place | 4096 | 10034.349999999999 | 15001.835000000001 | 1148 | true |
| Payload rotation + atomic replace | 4096 | 12851.15 | 17191.635 | 5321 | true |
| Seal + atomic write | 262144 | 5282.5 | 6752.25 | 263369 | true |
| DEK-only rewrap in place | 262144 | 12869.1 | 16984.895 | 1148 | true |
| Payload rotation + atomic replace | 262144 | 14126.15 | 18894.804999999997 | 263369 | true |

두 payload 크기에서 rewrap 파일 쓰기는 `1148` bytes로 유지됐지만,
큰 payload의 rotation은 전체 `263369`-byte envelope을 썼다. 이는 실제
암호화와 파일 경로를 통한 DEK-only 저장 주장의 검증이지만, 여전히 단일
호스트 임시 파일시스템 benchmark이며 운영 object storage나 KMS benchmark는
아니다.

#### 독립 Ubuntu 실행환경 재검증

Windows 단일 실행환경 의존성을 줄이기 위해 같은 18개 조건을 Ubuntu
24.04.5 LTS VM에서 commit `77a4f67` 기준으로 재실행했다. Python `3.12.3`,
4개 vCPU, native `cryptography` ML-KEM-768, 워밍업 50회, 조건별 1,000회,
`fsync`, 사후 복호화 검증을 사용했다. 결과는
`m1_storage_e2e_linux.csv`와 `m1_storage_e2e_linux.json`에 Windows
artifact와 분리해 보존했으며 18개 행 모두 검증에 성공했다.

| 연산 | Payload bytes | p50 (µs) | p95 (µs) | 파일 쓰기 bytes | 검증 |
|---|---:|---:|---:|---:|---|
| Seal + atomic write | 4096 | 5130.9815 | 8610.918549999999 | 5321 | true |
| DEK-only rewrap in place | 4096 | 5268.6965 | 7713.468349999999 | 1148 | true |
| Payload rotation + atomic replace | 4096 | 5109.5905 | 8247.5455 | 5321 | true |
| Seal + atomic write | 262144 | 6455.9015 | 9157.64125 | 263369 | true |
| DEK-only rewrap in place | 262144 | 5313.5425 | 7754.1633999999995 | 1148 | true |
| Payload rotation + atomic replace | 262144 | 6636.5785 | 9314.91405 | 263369 | true |

이는 독립 물리 하드웨어 replication이 아니라 동일 Windows 호스트 위의
독립 실행환경 검증이다. 따라서 Windows와 Linux 지연 분포를 합치지
않았다. Linux에서도 DEK-only rewrap와 payload rotation의 write footprint
차이가 재현됐지만, 지연은 각 임시 파일시스템에 귀속되는 값으로 해석한다.

### 6.3 소규모 exact scheduling oracle

정책 heuristic과 단순한 순서 artifact를 구분하기 위해 `N ∈ {5, 6, 7, 8}`,
seed `42`–`46`에서 별도 exact enumeration을 수행했다. 각 arm의 eligible
레코드에 가능한 모든 순서를 열거하고, 같은 Q-day·KMS QPS·worker·IO
속도·M1 timing·제외 집합·rotation 조건으로 다시 시뮬레이션했다. 따라서
이 oracle은 순서만 바꾸는 소규모 검증이며, 전체 규모의 최적화 주장이
아니다.

다음은 `N=8`에서 5개 seed의 평균이다. 상대 `E_w` gap은 등록 순서가
열거된 최선 순서보다 얼마나 큰지, rank는 전체 순열 중 등록 순서의
평균 순위다. 전체 크기·구간은 `m2_exact_oracle_summary.csv`에 있다.

| Arm | Exact oracle 대비 상대 E_w gap | 등록 순서 rank |
|---|---:|---:|
| A0 FIFO | 0.5499080089274997 | 25785.6 / 40320 |
| A1 차등 | 0.12239076002950293 | 535.2 / 40320 |
| A2 만료 제외 | 0.0661511248672524 | 2.4 |
| A3 적응형+회전 | 0.04230782859018381 | 2.4 |
| B1 EDF | 0.6820712347213407 | 40320 / 40320 |
| C1 연속형 보존기간 | 0 | 1 / 40320 |

C1은 네 가지 크기와 다섯 seed의 20회 실행 모두에서 열거 oracle에
도달했다. 이는 소규모 simulator 조건에서 C1의 분석적 해석을 지지하지만,
A1과 A3의 nonzero gap은 이 정책들이 소규모 instance에서도 exact
optimizer는 아님을 보여준다. 전체 M2 규모의 전역 최적해를 뜻하지 않는다.

### 6.4 KMS QPS × IO 2요인 민감도

별도 IO 민감도는 KMS 용량을 고정했고, 기존 bottleneck 실험은 두 자원을
동시에 바꾸지 않았다. 따라서 KMS `50`, `200`, `1000` QPS와 가정 IO
속도 `1`, `5`, `50`, `500` MB/s를 factorial로 조합해 같은 30개 seed,
Q-day `2033`, 워커 `1`에서 실행했다. 아래는 30-seed 평균
`A3 E_w - A2 E_w`이며, 음수는 A3가 유리함을 뜻한다.

| KMS QPS \ IO (MB/s) | 1 | 5 | 50 | 500 |
|---:|---:|---:|---:|---:|
| 50 | -4.000690845344651e-05 | -6.276619248685216e-05 | -6.788703139438387e-05 | -6.83991152851328e-05 |
| 200 | 1.116782426040888e-05 | -1.159145977301208e-05 | -1.67122986805295e-05 | -1.7224382571280194e-05 |
| 1000 | 2.481441965077436e-05 | 2.0551356173553176e-06 | -3.0657032901646835e-06 | -3.577787180916672e-06 |

상호작용은 명확하다. 50 QPS에서는 네 IO 조건 모두 A3가 A2보다 낮고,
200 QPS에서는 5 MB/s 이상에서만 낮으며, 1000 QPS에서는 50 MB/s
이상에서만 낮다. A1·A2·C1의 상대 순서는 12개 cell에서 유지됐다.
QPS와 IO 모두 assumed model parameter이며 vendor 측정값이 아니다. 전체
arm별 평균과 구간은 `m2_qps_io_sensitivity_summary.csv`에 기록했다.

### 6.5 Worker 병렬성 민감도

기본 M2는 worker `1`개이므로, Q-day `2033`, KMS `200` QPS, 가정 IO
`5` MB/s에서 worker `1`과 `4`를 같은 30개 seed로 비교했다. 표는 평균
`E_w`다.

| Worker 수 | A0 FIFO | A1 차등 | A2 만료 제외 | A3 적응형+회전 | C1 연속형 |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.0005994410126541649 | 0.000331854372659717 | 0.00010298410425988334 | 9.139264448687126e-05 | 0.000245880038056895 |
| 4 | 0.0005785956397840956 | 0.00032031610290113104 | 9.940509657183609e-05 | 8.23578856679527e-05 | 0.00023733209695263308 |

노출 순서는 A3 < A2 < C1 < A1 < A0로 유지됐다. Worker 증가에 따른
평균 `E_w` 감소율은 arm별 `3.48%`–`9.89%`였고 A3에서 가장 컸다.
Worker `4`에서 A0/A1/C1의 KMS 이용률은
`99.99963965131698%`, A2는 `99.99848781387654%`, A3는
`99.92433030514012%`였으며, A3 IO 이용률은
`13.406519240576317%`에서 `15.67370728628818%`로 증가했다. 따라서
worker 증가는 무조건적인 선형 가속이 아니라 KMS 병목을 더 뚜렷하게
만든다. Worker 수도 simulator의 assumed parameter이며, 전체 구간은
`m2_worker_sensitivity_summary.csv`에 기록했다.

### 6.6 Workload 규모 민감도와 A3 구현 동치성 점검

기본 `N=10000`에 결과가 고정되지 않았는지 확인하기 위해
Q-day `2033`, KMS `200` QPS, worker `1`, 가정 IO `5` MB/s, seed `42`--`46`에서
`N=1000`, `10000`, `100000`을 반복했다. 표는 평균 `E_w`다.

| N | A0 FIFO | A1 차등 | A2 만료 제외 | A3 적응형+회전 | C1 연속형 |
|---:|---:|---:|---:|---:|---:|
| 1000 | 5.9717972780503066e-05 | 3.3059423524706906e-05 | 1.0334309940430806e-05 | 9.243502878009594e-06 | 2.4611670753536242e-05 |
| 10000 | 0.0005995880047237432 | 0.0003312187126188771 | 0.00010291275535068542 | 9.153272493178611e-05 | 0.00024521613867720305 |
| 100000 | 0.005991047360103935 | 0.0033177803293057222 | 0.0010307698380220534 | 0.000913351478002144 | 0.002458241238145674 |

세 규모에서 노출 순서는 A3 < A2 < C1 < A1 < A0로 유지됐다. `N=1000`에서
`10000`으로 갈 때 평균 `E_w` 증가 배수는 arm별 `9.902385074119854`–
`10.040327506219347`, `10000`에서 `100000`으로 갈 때는
`9.978414590877858`–`10.024793846793449`였다. A2 대비 A3 감소율은 각각
`10.555199802491508%`, `11.057939688934308%`, `11.39132672383103%`였다.
따라서 이 workload model에서는 규모를 바꿔도 노출 순서가 유지되지만,
운영 capacity를 예측하는 실험은 아니다.

Scale runner는 큰 원장에서 등록된 A3 priority rule의 O(`N log N`) 구현을
사용했다. 원래 adaptive selector와의 record ID 순서는 `N=1000`, seed
`42`--`46`에서 모두 일치했고, 근거는 `m2_scale_a3_equivalence.csv`에
있다. `N=100000`에서 selection wall time은 이 호스트에서 A0
`41.30876` ms부터 A3 `487.6791` ms까지였다. 이는 단일 Windows 호스트의
구현 비용 지표이지 서비스 처리량이나 KMS benchmark가 아니다. 전체 실행과
5-seed 구간은 `m2_scale_sensitivity_runs.csv`,
`m2_scale_sensitivity_summary.csv`에 기록했다.

### 6.7 독립 workload model 민감도

Seed 반복만으로는 하나의 보존기간·payload 생성모형 의존성을 검증할 수
없으므로, `N=10000`, Q-day `2033`, KMS `200` QPS, worker `1`, 가정 IO
`5` MB/s를 고정하고 같은 30개 seed(`42`--`71`)에서 다섯 synthetic
workload profile을 비교했다. 실제 보험사 원장에 적합한 분포가 아니라
assumed scenario다.

| Workload profile | A2 `E_w` | A3 `E_w` | C1 `E_w` | A3 대 A2 | `E_w` 순서 |
|---|---:|---:|---:|---:|---|
| Default reference | 0.00010298410425988334 | 9.139264448687126e-05 | 0.000245880038056895 | 11.255581486401726% 낮음 | A3 < A2 < C1 < A1 < A0 |
| Short-retention-heavy | 1.5908979721133452e-05 | 1.506462424955569e-05 | 0.00028601640918540083 | 5.307414343209716% 낮음 | A3 < A2 < C1 < A1 < A0 |
| Long-retention-heavy | 0.00039009916244956225 | 0.0003341557106719554 | 0.0003505405084125785 | 14.340828477128564% 낮음 | A3 < C1 < A2 < A1 < A0 |
| Payload-heavy | 0.00010297414799374712 | 0.00012674828822045617 | 0.0002459456326867995 | 23.0874842762988% 높음 | A2 < A3 < C1 < A1 < A0 |
| Recent records | 0.00021172301504332892 | 0.00022640103429221397 | 0.00033062468634826296 | 6.93265172228972% 높음 | A2 < A3 < C1 < A1 < A0 |

A3는 default, short-retention-heavy, long-retention-heavy에서 가장 낮았지만,
payload-heavy와 recent-record에서는 A2보다 높았다. Payload-heavy에서 A3
IO 이용률은 `42.56055991741079%`로 default의
`13.406519240576317%`보다 크게 증가했다. 따라서 이 결과는 A3의 보편적
우월성이 아니라, payload rotation 이익이 저장 비용을 상회할 때 유리한
조건부 정책임을 지지한다. 전체 30-seed 실행·구간·profile 정의는
`m2_workload_sensitivity_runs.csv`,
`m2_workload_sensitivity_summary.csv`,
`m2_workload_sensitivity_summary.json`에 기록했다.

### 독립 Ubuntu M2 runtime 재현

전체 M2 pipeline을 Ubuntu 24.04.5 LTS VM에서 commit `ec4d2a1` 기준으로
재실행했다. calibrated sweep, 5·30-seed 반복, continuous-retention
baseline, IO 및 KMS-QPS × IO 민감도, worker 병렬성, workload 규모,
독립 workload profile, 소규모 exact oracle을 포함했다. 결과는
`m2_linux/run_manifest.json`에 `dirty: false`인 12개 실행으로 기록했고,
모든 synthetic 입력은 동일한 M1 timing artifact를 사용했다.

대표 조건(`q_day=2033`, KMS `200` QPS, worker `1`)의 Linux `E_w`는
Windows와 같은 값과 순서를 재현했다.

| Arm | Linux `E_w` |
|---|---:|
| A0 FIFO | 0.0006004297386171089 |
| A1 tiered | 0.00033254727153875783 |
| A2 expiry exclusion | 0.00010280097097741967 |
| A3 adaptive rotation | 9.023420284773591e-05 |
| B1 EDF | 0.000953722683217371 |

비교한 결정론적 CSV 26쌍 중 24쌍은 byte-identical이었다. 차이가 난
scale CSV 2쌍은 `selection_wall_ms`와 `simulation_wall_ms`뿐이며,
이는 host-specific 실행시간이다. 따라서 노출·자원·robustness·workload·
exact-oracle 결과는 host 간 pooled estimate로 사용하지 않았다. 동일
Windows 물리 호스트 위 VM이므로 독립 물리 하드웨어 검증은 아니다.

같은 seed끼리 짝지은 상대 감소 분석도 수행했다. 양의 값은 기준 arm보다
E_w가 낮다는 뜻이다.

| 비교 | 평균 상대 E_w 감소 | paired 95% 구간 |
|---|---:|---:|
| A1 대 A0 | 0.44637011855989844 | 0.4448651800965276–0.4478750570232693 |
| A2 대 A1 | 0.6896664414561678 | 0.6890426008493568–0.6902902820629789 |
| A3 대 A1 | 0.7245936211100769 | 0.723741213501072–0.7254460287190817 |
| B1 대 A0 | -0.5904777808824426 | -0.594429166258579–-0.5865263955063063 |

이는 paired seed 차이에 대한 정규근사 구간이며, 운영 보험사 모집단에 대한
유의성 검정이 아니다.

같은 30개 seed 쌍을 복원추출해 10,000회 재표본화하는 percentile bootstrap도
수행했다. `E_w` 상대 감소의 bootstrap 95% 구간은 A1 대 A0
`0.4448850154764386`–`0.44787505450827264`, A2 대 A1
`0.6890383582214253`–`0.6902564189932289`, A3 대 A1
`0.7237566654630812`–`0.7254087983225289`, B1 대 A0
`-0.5944094973569994`–`-0.5866846063303253`였다. C1 대 A1 구간은
`0.25840907820658887`–`0.25975027886239205`였다. 이는 정규근사 결과의
방향을 유지하지만, 결정론적 합성 seed 쌍에 대한 robustness 구간이지
모집단 추론이나 p-value가 아니다. bootstrap seed는 `20261205`이며 전체
metric 결과는 `m2_bootstrap_effects.csv`에 있다.

`rho`는 A2/A3에서 제외한 레코드의 노출이 어느 정도 남는지를 나타내는
잔여 기밀성 비율이다. seed `42`, Q-day `2033`, KMS `200` QPS, 워커
`1`의 민감도는 다음과 같다.

| 잔여 비율 rho | A2 유효 E_w | A3 유효 E_w |
|---:|---:|---:|
| 0.0 | 0.00010280097097742004 | 9.023420284773575e-05 |
| 0.25 | 0.00012369462127393146 | 0.0001138095512141673 |
| 0.5 | 0.0001445882715704438 | 0.00013738489958059843 |
| 1.0 | 0.0001863755721634659 | 0.00018453559631345987 |

`rho=0`은 “만료 후 기밀 의무가 끝난다”는 A2/A3의 정책 가정이다.
`rho`가 커질수록 제외의 이점은 줄어들며, 이는 A2가 암호학적 안전성이나
법적 판단이 아님을 보여준다.

## 7. 검증된 표준과 연구 위치

NIST IR 8547 **최종본** [2]은 양자 취약 공개키 체계에서 PQC 체계로의
이행을 알고리즘 교체 하나가 아닌 조직·시스템 이행 문제로 다룬다. ML-KEM은
FIPS 203 [1], KEM 용어·권고는 SP 800-227 [3], AES-GCM은 SP 800-38D
[4]를 근거로 삼는다. X-Wing [5]은 RFC가 아닌 개별 Internet-Draft이며,
본 연구의 `X25519+ML-KEM-768+HKDF-SHA256` 로컬 Hybrid 결합과 동일하지
않다. AWS의 하이브리드 TLS 운영 문서 [6]와 봉투암호화·DEK-only 재암호화
문서 [7]도 전송·운영 맥락의 근거이지 본 저장소의 성능값은 아니다.

HNDL의 장기 기밀성 맥락은 Mosca [8], 금융 기록의 수년~수십 년 지평을
다룬 스코핑 리뷰 [9], 전송 프로토콜 재키잉을 분석한 arXiv 프리프린트
[10], 양자 보안 정책 SLR [13], BIS Project Leap [14], 금융보안원
[25], KIRI [26]에서 확인했다. 이 자료들은 본 합성 원장의 성능이나
보존기한 가중 노출일을 측정한 선행이 아니다.

PQC 저장 성능의 성격도 분리했다. `arXiv:2610.21457` Lingala et al.
[11]은 객체 스토리지 처리량·오버헤드를 측정한 프리프린트이며 HNDL
이관정책 연구가 아니다. Razzaq [12]는 엔터프라이즈 DEK/KEK 재래핑의
**해석적 성능 모델**이지 본 연구와 같은 실측이 아니다. 따라서 두 문헌의
수치를 M1/M2 결과와 직접 합치지 않는다. Naranjo Cordero et al. [13]와
보험·건강보험 블록체인 리뷰 [27], [28]도 각각 정책·응용 맥락으로만
사용한다.

가장 가까운 선행은 Pavliv의 SCDE [16]이지만, 본 연구는 보험 보존등급,
ML-KEM DEK 재래핑 순서, 등급별 gas, 그리고 파기 증거의 한계를 함께
평가한다. TeleZK-L2 [17]는 데이터 이관·배치 전략 논문이 아니라 원격의료
zk-SNARK L2 검증 프레임워크와 부속 Key Shredding 사례다. Boneh–Lipton
[15]는 키 통제에 의한 파기의 기초 개념을, Ghaly et al. [18]은 삭제
감사 프레임워크를 제공한다.

EDPB Guidelines 02/2025 v2.0 [19]은 온체인 식별자·메타데이터도 개인정보가
될 수 있고 오프체인 처리를 고려해야 한다는 비교 규범이다. GDPR 제17조
[20]은 EU 비교 근거이며, 국내 1차 파기 근거는 개인정보 보호법 제21조
[21]이다. 보존기간 모델은 금소법 시행령 제26조 [22], 신용정보법
제20조의2 [23], 상법 제33조 [24]를 병기한다. 이 법령들은 서로 다른
구조를 가지므로 P5/P10/P30은 단일 법정표가 아니다. 특히 P30의 30년은
법정 숫자가 아니라 장기 보장기간을 둔 모델링 가정이며, 본 연구는 법령 간
적용 관계나 crypto-shredding의 법적 충족 여부를 판단하지 않는다.
세부 서지는 `paper/references_verified.md`와 영문 원고의 References에
기록했다.

## 8. 사전등록 가설 판정

`hypotheses.json`의 artifact-derived 판정은 H1–H5 모두 `accepted=true`이다.
H1의 DEK-only rewrite ratio는 `1.0`, `2N/K` 기준 대비 makespan ratio는
`1.0360349999994032`였다. H2의 A0 대비 E_w 상대 감소값은
`0.4461512311087882`, H3의 A1 대비 상대 감소값은
`0.6908680967318104`였다. H4의 register gas spread는
`0.00016465422612513722`, 최대 shred gas는 `31634`, 최소 register gas는
`72870`이었다. H5의 Hybrid/RSA-3072 wrapped-size ratio는
`3.0729166666666665`, native rewrap p50 ratio는
`0.11638725533222154`였다.

이는 사전등록 기준에 대한 이번 실험의 판정이지 보편적인 성능 보장이
아니다. H2·H3는 합성 원장과 정책 모형에, H4는 로컬 Anvil 실행에,
H5는 native M1 측정 행에 조건부이다.

## 9. 결론과 한계

이번 artifacts는 세 가지 제한된 결론을 지지한다.

1. native ML-KEM-768과 연구용 Hybrid 구성은 AES-GCM envelope에서 DEK-only
   재래핑 경로로 동작했고, payload ciphertext를 보존하는 저장 구조를
   확인했다.
2. A1은 총 작업량을 늘리지 않고 장기 보존 레코드를 먼저 처리해
   보존기한 가중 노출을 낮췄다. B1 결과는 단순 EDF만으로 충분하지 않음을
   보였다. A2의 추가 절감은 만료 시 기밀 의무가 종료된다는 정책 가정에만
   조건부이다.
3. M3 registry는 로컬 Anvil에서 migration·shredding의 감사 상태를
   기록하고, 측정된 n 수준에서 비교적 안정적인 gas 결과를 보였다.

추가로 Ubuntu VM에서 실행한 독립 환경 검증은 18개 storage 조건의
복호화 검증 성공과 DEK-only/payload rotation의 서로 다른 write footprint를
재현했다. 다만 동일 물리 호스트 위의 VM이므로 독립 하드웨어 replication은
아니며, Windows와 Linux 지연을 통합하지 않는다.
동일 VM의 전체 M2 runtime 재현도 대표 조건의 `E_w` 순서와 deterministic
policy output을 재현했지만, scale wall time은 host-specific 값으로
해석한다.

반대로 이번 결과는 과거에 수확된 사본을 되돌리지 않고, 법적 보존정책의
유효성을 판정하지 않으며, 운영 KMS/HSM 성능이나 메인넷 gas를 예측하지
않는다. Crypto-Shredding도 모든 외부 키 사본의 부재를 증명하지 않는다.
Hybrid 결합 방식은 개별 Internet-Draft와 동일하지 않은 로컬 구성으로,
표준 프로토콜로 주장하지 않는다(`paper/references_verified.md` V6).

## 수치 출처

이 요약의 수치는 다음 artifacts에서만 가져왔다.

- M0: `env_notes.md`, `m0_smoke.json`
- M1: `size_table.csv`, `microbench.csv`
- M2: `m2_exposure.csv`, `m2_bottleneck.csv`,
  `m2_qday_sensitivity.csv`, `m2_summary.json`, `m2_repeat_runs.csv`,
  `m2_repeat_summary.csv`, `m2_repeat_summary.json`,
  `m2_rho_sensitivity.csv`, `m2_rewrap_calibration.csv`,
  `m2_rewrap_calibration.json`, `m2_robustness_runs.csv`,
  `m2_robustness_summary.csv`, `m2_robustness_summary.json`,
  `m2_robustness_rho_sensitivity.csv`, `m2_robustness_effects.csv`,
  `m2_robustness_effects.json`, `m2_continuous_baseline_runs.csv`,
  `m2_continuous_baseline_summary.csv`, `m2_continuous_baseline_summary.json`,
  `m2_continuous_baseline_effects.csv`, `m2_continuous_baseline_effects.json`,
  `m2_io_sensitivity_runs.csv`, `m2_io_sensitivity_summary.csv`,
  `m2_io_sensitivity_summary.json`,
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
  `m2_linux/m2_linux_replication_summary.json`,
  `m2_linux/run_manifest.json`,
  `fig_exposure.svg`
- M3: `gas_table.csv`, `shred_verification.json`
- 가설 판정: `hypotheses.json`
- 실행 provenance: `run_manifest.json`

## 검증된 참고문헌 28편

번호와 자료 유형은 `paper/references_verified.md`와 영문 원고에
동일하게 맞췄다.

1. NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*,
   FIPS 203 (2024), https://doi.org/10.6028/NIST.FIPS.203
2. D. Moody et al., *Transition to Post-Quantum Cryptography Standards*,
   NIST IR 8547 **Final** (2026), https://doi.org/10.6028/NIST.IR.8547
3. G. Alagic et al., *Recommendations for Key-Encapsulation Mechanisms*,
   NIST SP 800-227 (2025), https://doi.org/10.6028/NIST.SP.800-227
4. M. Dworkin, *Recommendation for Block Cipher Modes of Operation:
   Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D (2007),
   https://doi.org/10.6028/NIST.SP.800-38D
5. D. Connolly, P. Schwabe, and B. E. Westerbaan, *X-Wing:
   general-purpose hybrid post-quantum KEM*, Internet-Draft -11 (2026),
   https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
6. Amazon Web Services, *Using hybrid post-quantum TLS with AWS KMS*,
   https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html
7. Amazon Web Services, *AWS KMS cryptography essentials*; *Post-quantum
   keys in AWS KMS*,
   https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html;
   https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html
8. M. Mosca, “Cybersecurity in an Era with Quantum Computers: Will We Be
   Ready?”, *IEEE Security & Privacy* 16(5), 38–41 (2018),
   https://doi.org/10.1109/MSP.2018.3761723
9. S. Baradziej, “Harvest Now, Decrypt Later as a Cross-sector Threat: A
   Scoping Review of Data-confidentiality Lifetimes Against Post-quantum
   Migration Readiness”, *International Journal of Computational Intelligence
   Systems* (2026), https://doi.org/10.1007/s44196-026-01526-2
10. J. Blanco-Romero et al., “On the Practical Feasibility of Harvest-Now,
    Decrypt-Later Attacks”, arXiv:2603.01091 (2026),
    https://arxiv.org/abs/2603.01091
11. R. R. Lingala et al., “Benchmarking Post-Quantum Key Encapsulation in
    S3-Compatible Object Storage under Client Concurrency”, arXiv:2610.21457
    (2026), https://arxiv.org/abs/2610.21457
12. H. H. Razzaq, “Post-Quantum Lattice-Based Cryptographic Schemes for
    Long-Term Data-at-Rest Protection in Enterprise Database Systems”,
    *STAP Journal of Security Risk Management* (2026),
    https://doi.org/10.63180/jsrm.thestap.2026.1.9
13. J. Naranjo Cordero et al., “Security policies in quantum computing:
    a systematic review”, *Discover Computing* (2026),
    https://doi.org/10.1007/s10791-026-10596-x
14. BIS Innovation Hub et al., *Project Leap phase 2: quantum-proofing
    payment systems* (2025),
    https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems
15. D. Boneh and R. J. Lipton, “A Revocable Backup System”, USENIX
    Security Symposium (1996),
    https://www.usenix.org/conference/6th-usenix-security-symposium/revocable-backup-system
16. A. S. Pavliv, “Blockchain-Based Anonymization Methods with Smart
    Contract for Data Expiry: Toward GDPR-Compliant Lifecycle Management”,
    *Academic Journals and Conferences* 10(2), 173–177 (2025),
    https://doi.org/10.23939/acps2025.02.173
17. P. Jayaraman and R. Delhibabu, “TeleZK-L2: a scalable zk-SNARK
    framework for privacy-preserving telehealth data verification on Layer-2
    blockchain”, *Frontiers in Blockchain* (2026),
    https://doi.org/10.3389/fbloc.2026.1762781
18. P. Ghaly et al., “Privacy-Preserving ‘Right to Be Forgotten’ in
    Configurable Blockchain Tokenization: A Cryptographic Audit Framework”,
    IEEE BRAINS (2025),
    https://doi.org/10.1109/BRAINS67003.2025.11302955
19. European Data Protection Board, *Guidelines 02/2025 on processing of
    personal data through blockchain technologies*, Version 2.0 (2026),
    https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en
20. European Parliament and Council, *GDPR*, Article 17 (2016),
    https://eur-lex.europa.eu/eli/reg/2016/679/oj
21. Republic of Korea, *Personal Information Protection Act*, Article 21,
    https://www.law.go.kr/법령/개인정보보호법
22. Republic of Korea, *Financial Consumer Protection Act Enforcement
    Decree*, Article 26, https://www.law.go.kr/LSW/lsLinkCommonInfo.do?lspttninfSeq=166901
23. Republic of Korea, *Credit Information Use and Protection Act*, Article
    20-2, https://law.go.kr/lsLinkCommonInfo.do?lsJoLnkSeq=1020414797
24. Republic of Korea, *Commercial Act*, Article 33,
    https://www.law.go.kr/lsLinkProc.do?joNo=003300&lsClsCd=L&lsNm=%EC%83%81%EB%B2%95&mode=11
25. 금융보안원, “금융권 양자컴퓨팅 활용 및 보안 관련 연구보고서 2종
    배포”, 보도자료 (2025-07-30),
    https://www.fsec.or.kr/bbs/detail?bbsNo=11751&menuNo=69
26. 임준수, *금융권의 양자내성암호 전환 과제*, KIRI 리포트 글로벌 이슈
    (2026-11-09),
    https://kiri.or.kr/report/downloadFile.do?docId=899089
27. T. Dominguez Anguiano and L. Parte, “The state of art, opportunities
    and challenges of blockchain in the insurance industry: a systematic
    literature review”, *Management Review Quarterly* (2023),
    https://doi.org/10.1007/s11301-023-00328-6
28. Y. Chen, C. Zhao, and Y. Gao, “Blockchain applications in health
    insurance: a review of applications, challenges, and prospects”,
    *Frontiers in Blockchain* (2025),
    https://doi.org/10.3389/fbloc.2025.1699290

외부 법조문은 모델의 맥락으로만 검토했으며, P30을 법정 30년으로
주장하지 않았다. Q-day와 운영 gas는 측정·확정값으로 쓰지 않았고,
검증 잔여 항목은 `paper/references_verified.md`와 PLAN.md 부록 A에
명시했다.
