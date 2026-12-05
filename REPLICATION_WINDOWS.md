# 다른 Windows 노트북에서 재현 실험하기

이 문서는 저장소의 합성 원장·로컬 암호·로컬 시뮬레이터를 **다른 물리적
Windows PC**에서 재실행하고, 결과를 GitHub에 보존하는 절차를 정의한다.
실험자는 먼저 GitHub의 이 파일을 연다.

<https://github.com/leeyonsei78/open_insurance_pqc_hndl/blob/main/REPLICATION_WINDOWS.md>

이 실험은 실제 보험 데이터, 고객 식별자, DEK·개인키, 운영 KMS/HSM,
외부 RPC, 메인넷·테스트넷을 사용하지 않는다. 모든 입력은 시드가 고정된
합성 데이터다.

## 1. 다른 PC의 역할과 결과 해석

다른 노트북은 `host2`라는 **독립 물리 호스트**로 기록한다.

- Windows 11이 권장된다. Windows 버전, CPU, RAM, 논리 코어 수는 반드시
  `run_manifest.json`에 남긴다.
- 같은 Windows라도 다른 물리 PC이면 replication으로 사용할 수 있다.
- M1 지연과 파일시스템 지연은 호스트별 값이다. 주 호스트와 합쳐 평균내지
  않는다.
- M2 결정론적 시뮬레이션의 `E_w`, arm 순위, 정책 출력은 주 호스트와
  비교한다. QPS·IO는 시뮬레이터 파라미터이며 운영 KMS 성능이 아니다.
- 두 번째 PC의 native ML-KEM 지원 여부가 달라도 실패가 아니다. backend와
  환경을 기록하고, native와 pure-Python 지연을 서로 비교하지 않는다.

## 2. GitHub에서 코드 받기

PowerShell에서 저장소를 받을 위치를 정하고, 작업 브랜치를 만든다.

```powershell
Set-Location C:\work
git clone https://github.com/leeyonsei78/open_insurance_pqc_hndl.git
Set-Location .\open_insurance_pqc_hndl
git pull --rebase
git switch -c experiment/windows-host2
git rev-parse HEAD
```

`git rev-parse HEAD`의 결과를 실험 기록에 적는다. 실험 중에는 코드를
수정하지 않는다. 재현 대상 commit이 정해져 있으면 `git checkout <commit>`
으로 고정하고, 마지막에 그 hash를 `host2_comparison.md`에 기록한다.

## 3. Windows 환경 준비

Python 3.13.x, Git, PowerShell을 준비한다. M3 컨트랙트 build/test와 Anvil
검증을 수행하려면 Foundry의 `forge`와 `anvil`도 설치한다. Ollama는
필요하지 않다.

### 3.1 Python 환경

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -r requirements.txt
python -m pytest -q
```

### 3.2 Windows PowerShell에서 Foundry 설치

공식 설치 문서:

<https://www.getfoundry.sh/introduction/installation>

현재 x86-64 Windows에서는 아래 두 설치 경로 중 하나를 선택한다.
`curl ... | bash` 방식은 **Git Bash 또는 WSL에서만** 실행하고,
Windows용 prebuilt installer 방식은 **PowerShell에서** 실행한다. 두
방식을 모두 실행할 필요는 없다.

#### 경로 A: PowerShell용 Windows prebuilt installer

PowerShell을 새로 열어도 사용할 수 있도록 사용자 PATH에도
`.foundry\bin`을 추가한다.

```powershell
$foundryBin = "$env:USERPROFILE\.foundry\bin"
New-Item -ItemType Directory -Force -Path $foundryBin | Out-Null
Invoke-WebRequest `
  https://github.com/foundry-rs/foundryup/releases/latest/download/foundryup_win32_amd64.exe `
  -OutFile "$foundryBin\foundryup.exe"
[Environment]::SetEnvironmentVariable(
  "Path",
  "$foundryBin;" + [Environment]::GetEnvironmentVariable("Path", "User"),
  "User"
)
$env:Path = "$foundryBin;$env:Path"
foundryup
```

저장소의 기존 측정 환경과 버전을 맞출 수 있으면 다음처럼 고정한다.

```powershell
foundryup --install 1.10.1
```

해당 버전을 배포 목록에서 찾지 못하면 최신 stable을 사용하고, 실제
설치된 버전을 manifest와 `host2_comparison.md`에 기록한다. 새 PowerShell
창에서 PATH가 반영되지 않으면 현재 창에서 다음을 실행하거나 PowerShell을
다시 연다.

```powershell
$env:Path = "$env:USERPROFILE\.foundry\bin;$env:Path"
forge --version
anvil --version
```

#### 경로 B: Git Bash 또는 WSL의 전통적인 `foundryup` 설치

PowerShell에서 아래 `curl ... | bash` 명령을 실행하지 않는다. Git Bash를
열거나 WSL 터미널에서 실행한다.

```bash
curl -L https://foundry.paradigm.xyz | bash
source ~/.bashrc
foundryup
forge --version
anvil --version
```

Git Bash/WSL에서 설치한 뒤에는 새 PowerShell 창에서도 PATH가 잡혀
`forge --version`과 `anvil --version`이 동작하는지 확인한다. PATH가 잡히지
않으면 Foundry의 `~/.foundry/bin`(Windows 사용자 설치에서는
`%USERPROFILE%\.foundry\bin`)을 사용자 PATH에 추가한다.

Windows ARM 또는 위 두 prebuilt 경로를 사용할 수 없는 환경은 공식 문서의
Git Bash, WSL, 또는 source-build 경로를 사용한다. source build는 Rust와 Windows
Visual Studio의 **Desktop Development With C++** workload가 필요하므로,
일반적인 재현 노트북에서는 PowerShell prebuilt installer를 우선 사용한다.

### 3.3 Foundry 설치 확인

```powershell
Set-Location .\contracts
forge build
forge test -vv
Set-Location ..
```

`forge build`의 lint warning은 출력될 수 있지만 build가 성공해야 한다.
테스트가 실패하면 결과를 저장하거나 논문 수치에 사용하지 않고, Foundry
버전·Python 환경·commit을 먼저 기록한다.

PowerShell 실행 정책 때문에 가상환경 활성화가 막히면, 현재 사용자 범위에서
한 번만 다음을 실행한 뒤 다시 활성화한다.

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## 4. 결과 저장 위치를 먼저 만든다

주 호스트의 기존 artifact를 덮어쓰지 않도록 반드시 별도 디렉터리를 사용한다.
중괄호 확장은 사용하지 않는다.

```powershell
$out = "paper\artifacts\replication\windows_host2"
New-Item -ItemType Directory -Force -Path $out
```

GitHub에 저장할 최종 위치는 다음과 같다.

```text
paper/artifacts/replication/windows_host2/
├── run_manifest.json
├── m0_smoke.json
├── env_notes.md
├── microbench.csv
├── size_table.csv
├── m2_rewrap_calibration.csv
├── m2_rewrap_calibration.json
├── m1_storage_e2e_windows_host2.csv
├── m1_storage_e2e_windows_host2.json
├── m2_*.csv
├── m2_*.json
└── host2_comparison.md
```

주 호스트의 `paper/artifacts/microbench.csv`, `m2_*.csv`,
`run_manifest.json`은 덮어쓰지 않는다.

## 5. M0 환경 확인

```powershell
python -m crypto.env_check --out $out
```

`m0_smoke.json`과 `env_notes.md`에 OS, Python, cryptography,
`kyber-py`, backend, CPU, RAM을 기록한다. 비밀키·DEK·평문은 파일에
생기지 않는다.

`run_manifest.json`의 `dirty: false` 원칙을 지키려면, 새 산출물이 생긴
뒤 다음 단계로 넘어가기 전에 commit한다.

```powershell
git add $out
git commit -m "M4: record Windows host2 environment"
```

## 6. M1 암호·저장소 실험

각 명령은 기존 artifact를 덮어쓰지 않고 `$out` 아래에 결과를 만든다.
manifest의 `dirty: false`를 유지하려면 각 명령 뒤에 산출물을 commit한다.

### 6.1 암호 suite benchmark

```powershell
python -m crypto.bench --out $out
git add $out
git commit -m "M1: measure Windows host2 crypto benchmark"
```

이 명령은 `microbench.csv`, `size_table.csv`를 생성한다. 내부적으로
조합별 워밍업과 1,000회 측정을 수행한다.

### 6.2 native rewrap calibration

```powershell
python -m crypto.calibration --out $out
git add $out
git commit -m "M1: record Windows host2 rewrap calibration"
```

native ML-KEM이 없는 PC에서는 명령 실패를 숨기지 않는다. `env_notes.md`에
fallback을 기록하고, 해당 PC의 native 지연 결과를 논문 수치로 사용하지 않는다.

### 6.3 local storage calibration

```powershell
python -m crypto.storage_calibration --out $out
git add $out
git commit -m "M1: record Windows host2 storage calibration"
```

### 6.4 end-to-end envelope storage benchmark

`--prefix`로 host2 전용 파일명을 사용한다.

```powershell
python -m crypto.storage_e2e --out $out --prefix m1_storage_e2e_windows_host2
git add $out
git commit -m "M1: measure Windows host2 envelope storage"
```

이 결과는 주 호스트와 합산하지 않고, payload 크기·write footprint·검증
성공 여부를 호스트별로 비교한다.

## 7. M2 독립 물리 호스트 실험

### 중요: M2 timing 입력의 출처

`simulator.runner`와 `simulator.repeat`는 저장소 루트의 커밋된
`paper/artifacts/microbench.csv`를 M1 timing 입력으로 읽는다. 따라서
host2의 `microbench.csv`를 루트에 복사하지 않는다.

이 절차에서는:

1. host2의 M1 benchmark는 host-specific artifact로 보존하고,
2. M2 scheduler는 주 호스트와 동일한 커밋된 timing input으로 실행해
   OS·호스트가 바뀌어도 정책 출력과 결정론이 유지되는지 확인한다.

### 7.1 대표 M2 조건

```powershell
python -m simulator.runner `
  --scheme ml-kem-768-native `
  --arm all `
  --n 10000 `
  --seed 42 `
  --kms-qps 200 `
  --workers 1 `
  --q-day 2033 `
  --out $out
git add $out
git commit -m "M2: reproduce Windows host2 representative run"
```

명령을 실행할 때 `--out`은 반드시 `$out`으로 유지한다. 대표 조건은
`q_day=2033`, KMS `200` QPS, worker `1`, `N=10000`, seed `42`다.

### 7.2 5-seed 반복

```powershell
python -m simulator.repeat `
  --out $out `
  --seeds 42,43,44,45,46 `
  --prefix m2_repeat_windows_host2
git add $out
git commit -m "M2: repeat Windows host2 exposure runs"
```

### 7.3 30-seed robustness

```powershell
python -m simulator.repeat `
  --out $out `
  --seeds 42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71 `
  --prefix m2_robustness_windows_host2
git add $out
git commit -m "M2: add Windows host2 robustness runs"
```

### 7.4 연속형 baseline

```powershell
python -m simulator.continuous_baseline --out $out
git add $out
git commit -m "M2: add Windows host2 continuous baseline"
```

## 8. 전체 민감도 재현(선택)

논문에 있는 모든 M2 민감도를 재현하려면 다음 명령을 `$out`에 대해
차례로 실행한다. 각 명령이 끝날 때마다 `git add $out`과 commit을 수행한다.

### 8.1 실험 1: A3 요인분해

A3 adaptive ordering과 payload rotation의 효과를 분리한다. 현재 저장소에
실행기가 포함되어 있으므로 새로 구현하지 말고 다음 명령을 실행한다.

```powershell
python -m simulator.arm_factorization `
  --out $out `
  --seeds 42,43,44,45,46 `
  --prefix m2_arm_factorization_windows_host2
git add $out
git commit -m "M4: add Windows host2 arm factorization"
```

생성물은 `A0`, `A1`, `A2`, 기존 `A3`, `A3-order-only`, `A2-rotate`,
`A3-full`을 포함한다. `A3-order-only`는 DEK-only, `A2-rotate`는 A2
순서와 payload rotation, `A3-full`은 A3 순서와 payload rotation이다.

### 8.2 실험 3: 보존등급 비율 sweep

P5/P10/P30 비율만 바꾼 5개 synthetic scenario를 30개 seed로 실행한다.
payload median, sigma, expiry mode, Q-day, KMS QPS, worker, IO 조건은
고정된다.

```powershell
python -m simulator.class_mix_sensitivity `
  --out $out `
  --seeds 42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71 `
  --prefix m2_class_mix_windows_host2
git add $out
git commit -m "M4: add Windows host2 class mix sensitivity"
```

두 실험의 CSV·JSON에는 실행 조건, seed, host, M1 timing source,
`workload_parameter_status`, 평균·표준편차·95% CI가 기록된다. `dirty:false`
manifest entry가 아닌 결과는 논문 수치로 사용하지 않는다.

### 8.3 기존 민감도 실행기

```powershell
python -m simulator.io_sensitivity --out $out
python -m simulator.qps_io_sensitivity --out $out
python -m simulator.worker_sensitivity --out $out
python -m simulator.scale_sensitivity --out $out
python -m simulator.workload_sensitivity --out $out
python -m simulator.exact_oracle --out $out
python -m simulator.bootstrap_effects --out $out
```

예를 들어 첫 명령 뒤에는 다음처럼 저장한다.

```powershell
git add $out
git commit -m "M2: add Windows host2 IO sensitivity"
```

나머지 명령도 `qps-io`, `worker`, `scale`, `workload`, `exact-oracle`,
`bootstrap` 순서로 각각 별도 commit한다. 이미 생성된 산출물을 다시
덮어쓰지 않으려면 각 실행 전에 `$out`의 기존 파일명과 `--out`을 확인한다.

## 9. host2 비교 기록 작성

실험이 끝나면 다음 파일을 직접 작성한다.

```text
paper/artifacts/replication/windows_host2/host2_comparison.md
```

최소한 다음 항목을 포함한다.

```markdown
# Windows host2 comparison

- Git commit:
- OS:
- CPU / RAM / logical CPUs:
- Python:
- cryptography:
- kyber-py:
- forge / anvil:
- backend:
- primary artifact:
- host2 artifact:

## M2 deterministic comparison

- A0/A1/A2/A3/B1 ordering:
- E_w values:
- ledger SHA-256:
- byte-identical CSV 여부:

## Host-specific measurements

- M1 latency는 primary와 host2를 pooled estimate로 사용하지 않음
- storage latency는 host별로 별도 보고
- 차이가 난 항목과 가능한 원인:
```

M2의 arm 순위가 다르면 결과를 숨기거나 주 호스트 파일로 덮어쓰지 않는다.
두 artifact를 모두 보존하고, ledger hash·commit·환경 차이를 먼저 조사한다.

## 10. manifest와 비밀 확인

`run_manifest.json`의 각 실행은 `dirty: false`여야 논문용으로 사용할 수
있다. PowerShell에서 확인한다.

```powershell
python -c "import json; p=r'paper\artifacts\replication\windows_host2\run_manifest.json'; d=json.load(open(p, encoding='utf-8')); assert d and all(not x.get('dirty', True) for x in d); print('all manifest entries: dirty=false')"
```

`dirty: true`가 있으면 JSON을 손으로 고치지 않는다. 이전 commit에서
작업 트리를 깨끗하게 만든 뒤 해당 단계부터 다시 실행한다.

다음 항목은 commit하지 않는다.

- `.venv/`
- `simulator/runs/`
- 개인키, DEK, wrap key, `.env`, 인증정보
- 실제 보험 데이터 또는 고객 식별자
- 임시 로그와 개인 PC 경로가 포함된 비공개 파일

최종 확인:

```powershell
git status --short
git diff --check
git log -5 --oneline
```

## 11. GitHub에 저장·공유

host2 산출물과 비교 기록을 작업 브랜치에 push한다.

```powershell
git add paper\artifacts\replication\windows_host2
git commit -m "M4: add Windows host2 replication artifacts"
git push -u origin experiment/windows-host2
```

GitHub에서 다음 경로를 확인한다.

```text
paper/artifacts/replication/windows_host2/
```

주 호스트 결과와 합치지 말고, Pull Request 또는 maintainer 승인 후
`main`에 병합한다. 병합 후 논문에서 사용할 수 있는 수치는
`host2_comparison.md`와 해당 `run_manifest.json`의 commit·host 정보가
함께 남아 있는 결과만 사용한다.

## 12. 논문 반영 원칙

- M1 latency와 storage latency: host별 표 또는 supplementary material로 분리
- M2 `E_w`·arm 순위·deterministic output: 주 호스트와 host2 비교 가능
- 두 PC의 성능을 합친 평균·p95를 만들지 않음
- host2가 같은 arm 순위를 재현하면 “independent physical-host
  replication”으로 표현
- 순위가 다르면 원인을 조사하고, 결론을 자동으로 일반화하지 않음
- 모든 새로운 숫자는 `paper/artifacts/replication/windows_host2/`의 CSV/JSON에서
  복사하고, 원고 표 옆에 artifact 경로와 commit을 기록

## 13. 다른 노트북의 OpenCode에 붙여 넣을 프롬프트

저장소 루트에서 `opencode`를 실행한 뒤, 아래 프롬프트를 그대로 붙여 넣는다.
실험 1은 A3 효과 요인분해이고, 실험 3은 보존등급 비율 민감도다.

```text
AGENTS.md, PLAN.md, REPLICATION_WINDOWS.md를 먼저 읽어라.

현재 작업은 다른 물리적 Windows PC의 host2 재현 실험이다.
실험용 branch는 experiment/windows-host2이고, 작업 트리는 clean이어야 한다.
주 artifact를 덮어쓰지 말고 모든 새 결과를
paper/artifacts/replication/windows_host2/ 아래에 저장하라.

이 요청은 계획만 작성하는 것이 아니라 문서의 절차를 실제로 수행하는
요청이다. REPLICATION_WINDOWS.md §2부터 순서대로 실행하고, 각 단계의
명령을 실제로 실행한 뒤 성공 여부와 생성된 artifact를 확인하라. 이미
완료된 단계는 결과를 확인하고 중복 실행으로 기존 파일을 덮어쓰지 마라.
실패를 숨기거나 테스트를 건너뛰지 말고, 실패하면 원인과 다음 조치를
보고한 뒤 해당 단계에서 멈춰라. 관리자 권한·인증정보·사용자 확인이
필요한 경우에만 질문하고, 그 외에는 문서의 지시에 따라 자율적으로
진행하라.

forge 또는 anvil 명령이 없으면 실험을 시작하지 말고 §3.2의 Foundry
설치를 먼저 수행하라. 현재 OpenCode의 Windows 셸이 PowerShell이면
§3.2 경로 A(Windows prebuilt installer)를 사용하라. PowerShell에서
`curl ... | bash`를 실행하지 마라. Git Bash 또는 WSL을 사용해야 하는
경로 B만 가능한 환경이면 사용자에게 Git Bash/WSL에서 해당 설치 명령을
실행하도록 요청한 뒤, 설치가 끝나면 PowerShell에서 `forge --version`과
`anvil --version`을 다시 확인하라. 설치 후 §3.3의 `forge build`와
`forge test -vv`가 성공하는지 확인하라.

중요한 실행 제약:
1. Ollama를 사용하지 마라. Ollama 설치 확인, localhost:11434 호출,
   LLM/API 호출, 외부 데이터 생성, 외부 RPC를 하지 마라.
2. workload와 policy는 저장소의 순수 Python deterministic 코드로만 생성하라.
   Ollama로 synthetic data, 파라미터, 해석을 만들지 마라.
3. 실제 보험 데이터, 고객정보, DEK, 개인키, .env를 읽거나 저장하지 마라.
4. 기존 A0/A1/A2/A3의 의미와 기존 artifact를 덮어쓰지 마라.
5. 측정하지 않은 수치를 문서나 CSV에 손으로 쓰지 마라.

먼저 다음을 확인하고 결과를 짧게 보고하라.
- git status --short --branch
- git rev-parse HEAD
- python --version
- python -m pytest -q
- forge --version
- anvil --version
- python -m crypto.env_check --out paper/artifacts/replication/windows_host2

실험 1: A3 요인분해
- 현재 저장소에 `simulator.arm_factorization` 실행기가 있으면 새 코드를
  다시 만들지 말고 아래 명령을 실행하라. 실행기가 없을 때만 필요한 최소
  구현을 추가하라.
- `python -m simulator.arm_factorization --out paper/artifacts/replication/windows_host2 --seeds 42,43,44,45,46 --prefix m2_arm_factorization_windows_host2`
- 기존 A2와 A3의 eligibility를 유지하라.
- 다음 세 변형을 별도 arm으로 구현하라.
  a) A3-order-only: A3 adaptive order, rotation=False(DEK-only)
  b) A2-rotate: A2 tiered order, rotation=True(payload rotation)
  c) A3-full: 기존 A3 adaptive order + rotation=True
- A0/A1/A2와 기존 A3의 결과도 같은 실행에 포함해 비교하라.
- N=10000, q_day=2033, kms_qps=200, workers=1,
  io_bytes_per_second=5000000을 고정하라.
- seed 42--46을 기본 반복으로 하고, 가능하면 42--71 robustness도 수행하라.
- E_w, E_u, p95 completion, makespan, rewrite_bytes,
  KMS utilization, IO utilization을 CSV/JSON으로 저장하라.
- 결과 파일 stem은 m2_arm_factorization_windows_host2를 사용하라.
- 기존 A0--A3 결과와 deterministic policy output이 변하지 않는 pytest 회귀
  테스트를 추가하라.

실험 3: 보존등급 비율 parameter sweep
- 현재 저장소에 `simulator.class_mix_sensitivity` 실행기가 있으면 새 코드를
  다시 만들지 말고 아래 명령을 실행하라. 실행기가 없을 때만 필요한 최소
  구현을 추가하라.
- `python -m simulator.class_mix_sensitivity --out paper/artifacts/replication/windows_host2 --seeds 42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71 --prefix m2_class_mix_windows_host2`
- payload median=4096, payload sigma=1.0, expiry_mode=baseline을 고정하라.
- P5/P10/P30 class share만 바꿔라.
- 최소한 다음 비율을 사용하라.
  (0.65,0.30,0.05), (0.50,0.30,0.20),
  (0.40,0.40,0.20), (0.20,0.30,0.50),
  (0.15,0.25,0.60)
- 각 비율에서 N=10000, seed 42--71, q_day=2033,
  kms_qps=200, workers=1, IO=5000000을 고정하라.
- A0/A1/A2/A3/C1의 E_w, exclusion_rate, makespan,
  rewrite_bytes를 summary CSV와 JSON으로 저장하라.
- 각 profile에 class share와 workload_parameter_status=
  "assumed synthetic scenario"를 기록하라.
- 결과 파일 stem은 m2_class_mix_windows_host2를 사용하라.

구현·실행 후:
- 새 public 함수에는 type hint를 붙이고 기존 coding style을 유지하라.
- pytest, forge build, forge test -vv를 모두 실행하라.
- 모든 manifest entry의 dirty가 false인지 확인하라.
- host2 결과를 primary paper/artifacts와 합산하지 마라.
- host2 비교 결과는 host2_comparison.md에 artifact 경로, commit,
  ledger hash, arm 순위, 차이점을 적어라.
- git diff --check와 git status --short를 확인하라.
- 산출물과 코드 변경을 experiment/windows-host2 branch에 commit하고,
  사용자가 승인하면 git push -u origin experiment/windows-host2를 실행하라.
```

이 프롬프트의 실험 실행 경로에는 Ollama가 없다. 다만 Ollama가 백그라운드에서
CPU·RAM을 사용 중이면 M1 latency와 storage 측정이 오염될 수 있으므로, M1을
측정하는 동안에는 다른 workload를 중지하거나 `host2_comparison.md`에
백그라운드 상태를 기록한다. M2의 순수 결정론적 결과에는 Ollama 호출이
없지만, 공정한 host 비교를 위해서도 다른 무거운 프로세스는 실행하지 않는다.
