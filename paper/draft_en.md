# Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against HNDL Threats

## Abstract

Long-retention insurance records face a harvest-now-decrypt-later (HNDL)
problem: a ciphertext and its wrapped data-encryption key (DEK) may be
copied before a future cryptanalytic transition. This study evaluates a
reproducible local design that re-wraps DEKs without re-encrypting payloads,
orders migrations by retention risk, and records controlled key-reference
removal on a local EVM chain. The experiment uses only a deterministic
synthetic ledger and local cryptographic implementations.

On the M1 host, the native `cryptography` ML-KEM-768 path completed a measured
rewrap at a p50 of `92.8` microseconds and a p95 of
`167.10999999999999` microseconds. Its wrapped DEK was `1148` bytes and its
complete test envelope was `5280` bytes for a `4104`-byte plaintext. The
hybrid X25519+ML-KEM-768 construction used `1180` wrapped-DEK bytes and
`5312` total envelope bytes. In the M2 synthetic schedule at Q-day `2033`,
KMS capacity `200` QPS, and one worker, the A0 FIFO arm had
`E_w = 0.0005983028055110026` days. A1 reduced this to
`0.00033136927225640593`, while A2 reduced it to
`0.00010243681381719955` after excluding `7634` of `10000` records under the
expiry policy assumption. A3 combined adaptive risk-per-rewrite-byte
ordering with payload rotation and produced
`E_w = 8.993553499035438e-05` days, but rewrote
`18447110` bytes instead of A2's `2716168` bytes. On local Anvil, the
representative gas measurements were `72882` for registration, `52120` for
recording migration, and `31634` for shredding. The shredding experiment
confirmed the expected state transition and a controlled off-chain
decryption failure, but it does not prove that every backup or external DEK
copy has been destroyed.

The results support retention-aware ordering and DEK-only migration as
engineering mechanisms for narrowing the *future* exposure window. They do
not reverse prior harvesting, establish a legal retention policy, or provide
a mathematical proof of deletion.

**Keywords:** HNDL, envelope encryption, DEK re-wrapping, ML-KEM-768,
X25519, synthetic insurance ledger, crypto-shredding, Anvil

## 1. Introduction

Long-retention insurance records are useful targets for HNDL adversaries
because the data may remain valuable after the first storage copy is made.
The design question in this study is narrower than “make all historical data
safe”: it is how quickly a migration can close the window during which a new
copy can still be harvested under a legacy wrapping scheme.

The system under study uses AES-256-GCM for payload encryption. A random DEK
encrypts the payload, and an asymmetric or KEM-based key-encryption
mechanism wraps that DEK. A migration therefore has two distinct options:

1. **DEK-only re-wrapping:** unwrap the existing DEK and wrap the same DEK
   under a new scheme. The payload ciphertext is preserved.
2. **DEK rotation:** create a new DEK, encrypt the payload again, and wrap the
   new DEK. This is retained as a storage-rewrite control arm.

The distinction matters for HNDL interpretation. Re-wrapping does not recall
or decrypt copies that were harvested before the migration. It only closes
the window for later harvests. Accordingly, this paper reports completion
times and exposure-window areas rather than claiming that re-wrapping
retroactively removes risk.

This work makes four bounded contributions:

- a five-suite M1 envelope microbenchmark covering RSA-OAEP, native and
  pure-Python ML-KEM-768, and the local hybrid construction;
- a deterministic M2 synthetic-ledger scheduler comparing FIFO, retention
  ordering, expiry exclusion, and adaptive rotation;
- an M3 local Anvil registry that stores salted/HMAC-style ciphertext
  commitments rather than plaintext or keys and records migration and
  shredding transitions;
- committed artifacts and manifests that distinguish measured values,
  scheduler parameters, policy assumptions, and limitations.

No production insurance data, customer identifiers, production KMS, external
RPC, mainnet, testnet, or real funds were used.

## 2. Threat Model and Policy Model

### 2.1 HNDL and the exposure window

An adversary is assumed to obtain a storage copy containing a payload
ciphertext, a wrapped DEK, and public metadata, while not obtaining the
internal KMS/HSM secret. A later cryptanalytic transition may make a legacy
RSA or elliptic-curve wrapping path unsafe. The migration objective is
therefore to reduce the area under the completion-time curve:

- `E_u = sum_i d_i`, the unweighted exposure in record-days;
- `E_w = sum_i r_i * d_i / sum_i r_i`, the retention-weighted exposure in
  days;
- `p95_completion_day`, the 95th percentile of completion time from the
  migration start.

Here `d_i` is the simulated completion time for record `i`, and `r_i` is its
remaining retention at the migration start. For an excluded record in A2 or
A3, the scheduler assigns zero migration exposure. This is not a statement
that the record was never copied; it is the explicit policy model used for
the expiry-exclusion arm.

### 2.2 Arms

The four M2 arms are:

- **A0:** FIFO over the deterministic shuffled synthetic ledger;
- **A1:** P30, then P10, then P5, with earliest expiry first within a class;
- **A2:** A1 after excluding records whose expiry year is on or before the
  selected Q-day;
- **A3:** A2's eligible set, selected adaptively by
  retention-risk per rewrite-byte pressure, with DEK rotation and payload
  rewriting.

A2 relies on a policy assumption: once the retention period ends, the
confidentiality obligation also ends, unless a legal hold or another
exception applies. That is a governance assumption, not a cryptographic
fact. If the obligation continues after expiry, the A2 exclusion benefit is
not valid. The contract separately models legal hold as a reason to reject
shredding.

### 2.3 Crypto-shredding boundary

The M3 registry stores a ciphertext commitment described as
`HMAC-SHA256(salt, ciphertext)`, calculated off-chain. It stores neither the
salt/HMAC secret nor the plaintext, DEK, wrapped-DEK bytes, or payload
ciphertext. `shredPolicy` is permitted only after expiry and when legal hold
is disabled. It clears the on-chain wrapped-DEK commitment and moves the
record to `SHEDDED`, while retaining the ciphertext commitment for audit
verification.

This is an audit boundary, not a deletion theorem. An on-chain `Shredded`
event proves that the controlled registry state changed. It cannot prove
that a backup, HSM export, memory dump, snapshot, or another external DEK
copy does not exist. The M3 `decrypt_fail_after_controlled_dek_discard`
result is therefore reported as a controlled off-chain check, not as a
mathematical proof of universal irrecoverability.

## 3. Experimental Method

### 3.1 Environment and reproducibility

The M0 artifacts report Windows 11, CPython `3.13.3`, `cryptography
51.0.1`, and `31.838` GiB of RAM on a host with `12` logical CPUs. Foundry
`forge` and `anvil` were both version `1.10.1`. Native ML-KEM-768 was
available and its round trip passed. The `kyber-py` fallback was version
`1.2.0` and also passed its round trip. AES-256-GCM and X25519 round trips
passed.

The M1 run used native and pure-Python ML-KEM where available. The M2
scheduler used the measured native ML-KEM p50 values of `39.0` microseconds
for wrap and `55.05` microseconds for unwrap, and the measured native
wrapped-DEK size of `1148` bytes. The M2 IO rate of `5000000` bytes per
second is explicitly recorded as an **assumed model parameter**, not a
hardware measurement.

All three run entries in `run_manifest.json` have `dirty: false`:

- M1: `20261205T080038Z-M1-microbench-n1000-warmup50`;
- M2: `20261205T082344Z-M2-n10000-seed42`;
- M3: `20261205T083449Z-M3-anvil`.

The M1 benchmark used `N=1000` observations and `50` warm-up iterations per
operation. M2 used `N=10000` and seed `42`, with KMS levels `50`, `200`, and
`1000` QPS, worker levels `1` and `4`, and Q-day scenarios `2030`, `2033`,
`2035`, and `2040`. M3 used a local Anvil chain with chain ID `31337` and
record levels `1`, `100`, and `1000`.

### 3.2 M1 envelope benchmark

The payload used for the size table was `4104` bytes. Latencies below are
microseconds and are copied from `microbench.csv`; the size columns are
copied from `size_table.csv`.

| Suite | Backend | Rewrap p50 | Rewrap p95 | Wrapped DEK bytes | Total envelope bytes |
|---|---:|---:|---:|---:|---:|
| RSA-2048-OAEP | native | 546.3499999999999 | 1049.0849999999998 | 256 | 4388 |
| RSA-3072-OAEP | native | 1708.95 | 3134.8500000000004 | 384 | 4516 |
| ML-KEM-768 | native | 92.8 | 167.10999999999999 | 1148 | 5280 |
| ML-KEM-768 | python | 9143.65 | 14435.595 | 1148 | 5280 |
| Hybrid X25519+ML-KEM-768 | native | 198.9 | 379.625 | 1180 | 5312 |

For additional context, the native ML-KEM wrap p50/p95 were `39.0` and
`83.30499999999999` microseconds, and its unwrap p50/p95 were `55.05` and
`90.3` microseconds. The hybrid wrap p50/p95 were `101.4` and
`205.07499999999993` microseconds, and its unwrap p50/p95 were `85.9` and
`136.67499999999984` microseconds.

The native and pure-Python latency paths are not treated as a scientific
performance comparison: they are different implementations and are reported
as separate backends. The byte comparison is meaningful within the recorded
storage formats. Native ML-KEM used a `64`-byte raw private seed in the size
table, while the `kyber-py` path used a `2400`-byte expanded decapsulation
key. The native ML-KEM public key was `1184` bytes; the hybrid public key was
`1216` bytes.

### 3.3 M2 scheduler

The scheduler models two KMS operations per eligible DEK migration, measured
M1 CPU service, a shared KMS rate, worker availability, and a shared IO
resource. The result is a deterministic discrete-event simulation, not a
second run of cryptographic operations over `10000` real keys. The artifact
therefore reports both measured M1 inputs and assumed scheduler parameters.

### 3.4 M3 registry and Anvil measurement

The registry is compiled with Solidity `0.8.24` and tested with Foundry.
The Anvil runner deployed the registry locally and submitted register,
recordMigration, and shredPolicy transactions. It measured gas from local
receipts for `n = 1`, `100`, and `1000`. It also tested expiry rejection,
legal-hold rejection, commitment verification after shredding, and
controlled off-chain decryption failure after discarding the DEK reference.

## 4. Results

### 4.1 M1 storage and rewrapping

The measured native ML-KEM rewrap p50 was `92.8` microseconds, compared with
`546.3499999999999` for RSA-2048-OAEP and `1708.95` for RSA-3072-OAEP. The
hybrid rewrap p50 was `198.9` microseconds. The hybrid wrapped DEK was
`1180` bytes, compared with `384` bytes for RSA-3072-OAEP; its total envelope
was `5312` bytes, compared with `4516` bytes for RSA-3072-OAEP.

The M1 measurements support the storage distinction used in M2: changing
the wrapping representation changes the wrapped-DEK component while leaving
the `4132`-byte AES-GCM payload ciphertext component in the size table. The
payload ciphertext component is therefore not rewritten in the DEK-only
arms.

### 4.2 Exposure-window results

The following rows are the Q-day `2033`, KMS `200` QPS, one-worker slice of
`m2_exposure.csv`.

| Arm | Eligible | Excluded | E_u (record-days) | E_w (days) | p95 completion day | Makespan days |
|---|---:|---:|---:|---:|---:|---:|
| A0 | 10000 | 0 | 5.9749319241898045 | 0.0005983028055110026 | 0.0011351295275749801 | 0.0011948668981478358 |
| A1 | 10000 | 0 | 5.9749319241898045 | 0.00033136927225640593 | 0.0011351295275749801 | 0.0011948668981478358 |
| A2 | 2366 | 7634 | 0.3345819688385616 | 0.00010243681381719955 | 0.00022296813752895224 | 0.0002827055081018697 |
| A3 | 2366 | 7634 | 0.3603489284519745 | 8.993553499035438e-05 | 0.00024209056079282874 | 0.0003191197256944455 |

A0 provides the model cross-check: its artifact value for
`E_w / makespan` is `0.5007275759655174`, close to the registered FIFO
coefficient check. A1 changes ordering but not total work, so its makespan
and unweighted exposure remain the same in this slice while its
retention-weighted exposure decreases. The artifact-derived H2 observed
relative reduction is `0.44615123110882327`.

A2 changes the eligible set. Under the expiry policy assumption, its
exclusion rate is `0.7634`, its KMS operation count is `4732`, and its
retention-weighted exposure is `0.00010243681381719955`. The artifact-derived
H3 observed relative reduction from A1 is `0.690868096731865`. This is a
conditional policy result, not a claim that records expiring before Q-day
are universally safe to leave under a legacy wrapper.

A3 has the same eligible count as A2 but rewrites the payload. Its
retention-weighted exposure is `8.993553499035438e-05`, while its makespan is
`0.0003191197256944455` days rather than A2's
`0.0002827055081018697` days. The adaptive arm rewrote `18447110` bytes,
including `15730942` payload bytes; A2 rewrote `2716168` bytes and no
payload bytes. This separates a lower exposure metric from a higher storage
rewrite burden.

### 4.3 KMS and storage load

The following rows are from `m2_bottleneck.csv` for Q-day `2033`. A0 and A1
have the same resource load because both migrate all `10000` records.

| Arm | KMS QPS | Workers | KMS ops | Rewrite bytes | Makespan days | KMS wait p95 ms | KMS util % | CPU util % | IO util % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A0 | 50 | 1 | 20000 | 11480000 | 0.0046670891203692685 | 0.0 | 99.19736928578996 | 0.23323781453317485 | 0.5693928997003782 |
| A0 | 200 | 1 | 20000 | 11480000 | 0.0011948668981478358 | 0.0 | 96.86496539501643 | 0.911014999539978 | 2.224019605469358 |
| A0 | 1000 | 1 | 20000 | 11480000 | 0.00026894097222237147 | 0.0 | 86.07148236605728 | 4.047511458263171 | 9.881006175622401 |
| A0 | 50 | 4 | 20000 | 11480000 | 0.0046296333755778485 | 119.67635000004861 | 99.99991908758393 | 0.05878120243866066 | 0.5739995355626752 |
| A0 | 200 | 4 | 20000 | 11480000 | 0.001157411153356268 | 29.676350000016782 | 99.99967635106596 | 0.23512423902040472 | 2.295992569020248 |
| A0 | 1000 | 4 | 20000 | 11480000 | 0.00023148522743057247 | 5.676350000005215 | 99.9983817761796 | 1.175605975756016 | 11.479814227904287 |
| A2 | 200 | 1 | 4732 | 2716168 | 0.0002827055081018697 | 0.0 | 96.86496539498499 | 0.9110149995398775 | 2.22401960546887 |
| A3 | 200 | 1 | 4732 | 18447110 | 0.0003191197256944455 | 0.0 | 85.8118663760681 | 0.807060603266959 | 13.381073020664626 |

The KMS rate remains the dominant modeled resource in the one-worker A0
cases: the KMS utilization entries are `99.19736928578996`,
`96.86496539501643`, and `86.07148236605728` percent for QPS `50`, `200`,
and `1000`, respectively. With four workers, the scheduler exposes modeled
KMS queue waiting, including `119.67635000004861` milliseconds at QPS `50`.
The A3 IO utilization is `13.381073020664626` percent in the selected slice,
higher than A2's `2.22401960546887` percent because payload bytes are
rewritten. These are scheduler outputs under the recorded assumed IO rate,
not measurements of a production storage system.

### 4.4 Q-day sensitivity

The Q-day sensitivity file keeps KMS at `200` QPS and workers at `1`. A0 and
A1 have no exclusions, so their values remain unchanged across the recorded
Q-day scenarios. A2 and A3 respond to the eligible set:

| Q-day | A2 eligible | A2 excluded | A2 exclusion rate | A2 E_w | A3 E_w |
|---:|---:|---:|---:|---:|---:|
| 2030 | 3599 | 6401 | 0.6401 | 0.00014066002711450517 | 0.00013255299917282347 |
| 2033 | 2366 | 7634 | 0.7634 | 0.00010243681381719955 | 8.993553499035438e-05 |
| 2035 | 1998 | 8002 | 0.8002 | 9.220480470160342e-05 | 7.777143327735892e-05 |
| 2040 | 1910 | 8090 | 0.809 | 8.526480331217432e-05 | 7.373189177070516e-05 |

This sensitivity is not a forecast of Q-day. It shows how the result changes
when the assumed scenario boundary changes. In particular, the policy
benefit of A2 depends on treating records at or before the boundary as
outside the HNDL-loss set.

### 4.5 M3 gas and verification

The Anvil gas table was:

| n | Register first | Register steady | recordMigration | shredPolicy |
|---:|---:|---:|---:|---:|
| 1 | 72882 | 72882 | 52120 | 31634 |
| 100 | 72882 | 72870 | 52108 | 31622 |
| 1000 | 72882 | 72882 | 52108 | 31634 |

The artifact-derived register spread is `0.00016465422612513722`, and the
maximum shred gas is `31634` versus a minimum register gas of `72870`.
These results meet the pre-registered H4 criterion in
`hypotheses.json` for this local implementation and measurement procedure.

The shred verification recorded:

- state before shredding: `2` (`MIGRATED`);
- state after shredding: `3` (`SHEDDED`);
- `shred_ok`: `true`;
- ciphertext commitment still verifies: `true`;
- controlled decryption failure after DEK-reference discard: `true`;
- pre-expiry shredding rejected: `true`;
- legal-hold shredding rejected: `true`.

The fact that the ciphertext commitment still verifies after shredding is
intentional. It supports integrity/audit lookup; it is not evidence that the
ciphertext remains decryptable or that all off-chain key copies are gone.

### 4.6 Pre-registered hypothesis decisions

The artifact-derived decisions in `hypotheses.json` accept H1 through H5 for
the recorded experiment. H1 observed a DEK-only rewrite ratio of `1.0` to
`N` times the measured wrapped-DEK size and a makespan ratio of
`1.03236499999973` to the `2N/K` reference. H2 observed an A0-relative
`E_w` reduction of `0.44615123110882327`. H3 observed an A1-relative
reduction of `0.690868096731865` with an A2 exclusion rate of `0.7634`.
H4 observed a register gas spread of `0.00016465422612513722`, a maximum
shred gas of `31634`, and a minimum register gas of `72870`. H5 observed a
hybrid-to-RSA-3072 wrapped-size ratio of `3.0729166666666665` and a native
rewrap-p50 ratio of `0.11638725533222154`.

These are decisions against pre-registered criteria, not universal
performance claims. In particular, H2 and H3 are conditional on the
synthetic ledger and policy model, H4 is local Anvil gas, and H5 uses the
recorded native M1 rows only.

## 5. Discussion

### 5.1 What re-wrapping does and does not do

The M2 results show why ordering matters even when total work is unchanged.
A1 moves long-retention records earlier and lowers `E_w` while preserving the
A0 total work in the selected scenario. This is a reduction in future
exposure-window area. It is not retroactive recovery: an adversary that
already harvested the old wrapped DEK retains that copy, and a later
cryptanalytic transition may still affect it.

### 5.2 The cost of policy exclusion

A2 obtains its lower exposure and workload by removing records from the
migration set. The result is therefore inseparable from the assumption that
confidentiality obligations end at retention expiry. Legal hold is modeled
as an explicit exception in M3, but the synthetic scheduler does not decide
whether a real record is legally eligible for destruction. A production
deployment would need an external retention and legal-hold decision before
applying A2.

### 5.3 Storage versus KMS bottlenecks

The DEK-only arms rewrite the measured wrapped-DEK representation rather than
the payload. A3 demonstrates the opposite tradeoff: its adaptive ordering
can produce a lower `E_w` in the selected scenario, but its payload
rewrite bytes and modeled IO utilization increase. The M2 result is useful
as a resource decomposition, not as a vendor or hardware benchmark, because
the IO rate is an assumed model parameter and CPU service is drawn from M1
measurements.

### 5.4 Crypto-shredding evidence

The registry provides a compact state transition and commitment audit trail.
It does not hold a key and does not erase every possible external copy. The
correct claim is therefore “controlled DEK-reference removal plus a
tamper-resistant state transition was recorded,” not “the chain mathematically
proved deletion.” The distinction is central when backups, HSM exports,
snapshots, or memory captures are outside the contract's control.

### 5.5 Threats to validity

First, the ledger is synthetic and the retention classes are a policy model,
not evidence of a particular insurer's legal obligations. Second, M2 is a
deterministic scheduler simulation driven by M1 p50 service values; it is not
an end-to-end KMS or storage deployment. Third, the M1 native and pure
Python latency paths must not be interpreted as an algorithm-only comparison.
Fourth, local Anvil gas is sensitive to compiler, optimizer, and execution
configuration and is not a mainnet gas forecast. Finally, the local hybrid
combination uses X25519, ML-KEM-768, and HKDF-SHA256 as recorded in the
repository; its standardization status remains the PLAN.md V6
`TO-VERIFY` item.

## 6. Conclusion

The committed M1-M3 artifacts support three bounded conclusions. First,
native ML-KEM-768 and the local hybrid construction can be integrated into
an AES-GCM envelope that re-wraps the DEK without rewriting the payload.
Second, retention-aware ordering narrows the modeled future exposure window,
while expiry exclusion adds a larger conditional reduction only under its
explicit policy assumption. Third, a local registry can record migration and
controlled shredding transitions at approximately stable gas across the
tested record levels, while preserving a commitment for audit verification.

These conclusions do not claim retroactive protection against harvested
copies, legal validity of the retention policy, production KMS performance,
or mathematical proof of deletion. The next research step is to keep those
boundaries explicit while extending sensitivity analysis and validating
operational key-management controls.

## Artifact Provenance

All numerical values in this draft are copied from the following committed
artifacts:

- M0 environment: `env_notes.md`, `m0_smoke.json`;
- M1: `size_table.csv`, `microbench.csv`;
- M2: `m2_exposure.csv`, `m2_bottleneck.csv`,
  `m2_qday_sensitivity.csv`, `m2_summary.json`, `fig_exposure.svg`;
- M3: `gas_table.csv`, `shred_verification.json`;
- hypothesis decisions: `hypotheses.json`;
- execution provenance: `run_manifest.json`.

No external legal clause, DOI, benchmark, Q-day prediction, or production
gas claim is introduced here. PLAN.md items marked `TO-VERIFY` remain
unresolved.
