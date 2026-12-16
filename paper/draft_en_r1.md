# Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against HNDL Threats

**Author:** Jongjae Lee (Independent Researcher, Seoul, Republic of Korea; `privat@naver.com`; ORCID: `https://orcid.org/0009-0001-2693-1482`)

## Highlights

- DEK-only ML-KEM-768 re-wrapping closes HNDL exposure without payload re-encryption.
- AWS S3 DEK re-wrapping stays O(1) at 4 MiB, achieving 1.78x-1.91x speedup.
- Single AWS KMS ReEncrypt cuts round-trip latency in half (124.6 vs 244.5 ms).
- Smith's WSPT rule orders migrations optimally when one stage is the bottleneck.
- Anvil EVM registry audits migration and shredding at stable gas cost.

## Abstract

Long-retention insurance records face a harvest-now-decrypt-later (HNDL)
threat: ciphertexts and wrapped data-encryption keys (DEKs) copied today may
be decrypted after a post-quantum transition. This study designs and
evaluates a policy-aware migration architecture that re-wraps DEKs using
NIST FIPS 203 ML-KEM-768 (and hybrid X25519+ML-KEM-768) without
re-encrypting payloads, prioritizes records by retention risk, and records
tamper-evident migration and crypto-shredding commitments on an EVM registry.

On the M1 host, native `cryptography` ML-KEM-768 re-wrapping achieved a
`130.75` us calibrated p50 (`1148`-byte wrapped DEK), while hybrid
X25519+ML-KEM-768 used `1180` bytes. Across five synthetic seeds at Q-day
`2033` (`200` QPS KMS, 1 worker), retention-weighted exposure fell from
`6.00e-4` days (FIFO A0) to `3.31e-4` (tiered A1), `1.03e-4` (expiry-excluded
A2), and `9.15e-5` (adaptive A3), whereas earliest-deadline-first (B1,
`9.54e-4` days) worsened exposure; a 30-seed robustness run preserved this
ordering. Local Anvil gas remained stable (`72,882` register, `52,120`
migrate, `31,634` shred).

To validate cloud bottlenecks, we benchmarked AWS KMS and S3 in
`ap-northeast-2` (`dirty=false`, temporary resources deleted). A single KMS
`ReEncrypt` (`124.61` ms p50) halved round-trip latency versus `Decrypt` +
`GenerateDataKey` (`244.52` ms), and DEK-only S3 re-wrapping stayed `O(1)`
across `4 KiB`--`4 MiB`. An integrated `10`-record run over AWS KMS/S3 and
a local EVM registry cost `544.19` ms per migration: `96.18%` off-chain,
`0.01%` commitment, `3.78%` on-chain, at `52,112.8` gas. Applying Smith's classical
rule, we show that risk-weighted shortest processing time (WSPT) ordering is
optimal when a single migration stage is the bottleneck. Together, the results establish
engineering bounds for narrowing future HNDL exposure without claiming
retroactive protection or mathematical proof of external copy deletion.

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

This work makes five bounded contributions:

- a five-suite M1 envelope microbenchmark covering RSA-OAEP, native and
  pure-Python ML-KEM-768, and the local hybrid construction;
- a deterministic M2 synthetic-ledger scheduler comparing FIFO, EDF,
  retention ordering, expiry exclusion, and adaptive rotation, with repeated
  seeds and residual-confidentiality sensitivity, plus a continuous
  retention-priority robustness baseline;
- an M3 local Anvil registry that stores salted/HMAC-style ciphertext
  commitments rather than plaintext or keys and records migration and
  shredding transitions;
- committed artifacts and manifests that distinguish measured values,
  scheduler parameters, policy assumptions, and limitations;
- real-cloud validation on AWS KMS and AWS S3 (`ap-northeast-2`), an
  integrated off-chain/on-chain end-to-end migration measurement on a local
  Anvil registry, and an application of Smith's weighted
  shortest-processing-time rule [29] that states when the migration ordering
  is optimal (single-bottleneck regimes) and when it is not (mixed
  bottlenecks).

No production insurance data, customer identifiers, mainnet, testnet, or
real insurance funds were used; the AWS validation used only synthetic
payloads and temporary KMS keys/S3 buckets deleted after measurement.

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

The five M2 arms are:

- **A0:** FIFO over the deterministic shuffled synthetic ledger;
- **A1:** P30, then P10, then P5, with earliest expiry first within a class;
- **A2:** A1 after excluding records whose expiry year is on or before the
  selected Q-day;
- **A3:** A2's eligible set, selected adaptively by
  retention-risk per rewrite-byte pressure, with DEK rotation and payload
  rewriting.
- **B1:** earliest-expiry-first (EDF) over all records, included as an
  ordering baseline that does not use retention classes or expiry exclusion.

A2 relies on a policy assumption: once the retention period ends, the
confidentiality obligation also ends, unless a legal hold or another
exception applies. That is a governance assumption, not a cryptographic
fact. If the obligation continues after expiry, the A2 exclusion benefit is
not valid. The contract separately models legal hold as a reason to reject
shredding.

The P5/P10/P30 classes are modeling abstractions rather than a claim that
one universal insurance schedule applies. Korean public sources provide
different retention structures, including a five-year upper bound for certain
personal-credit information [23], a ten-year or coverage-period structure for
financial-consumer records [22], and ten-year/five-year categories for
commercial records [24]. Article 21 of the Personal Information Protection
Act [21] supplies a separate destruction principle, including an exception
when another statute requires retention. Accordingly, P30 represents a long
coverage-period scenario; it is not presented as a statutory thirty-year
requirement. The model does not resolve the interaction among sector-specific
rules, and it does not treat any of these sources as a universal insurance
schedule.

### 2.3 Related standards and research position

NIST's final transition report treats migration from quantum-vulnerable
public-key systems as an organizational and engineering transition rather
than a one-time algorithm substitution [2]. FIPS 203 standardizes ML-KEM and
defines ML-KEM-768 as one of its parameter sets [1], while SP 800-227 gives
general KEM recommendations [3]. The payload layer follows the
authenticated-encryption model in NIST SP 800-38D [4]. X-Wing [5] is a
2026 individual Internet-Draft for a general-purpose hybrid KEM, not an RFC;
the local `X25519+ML-KEM-768+HKDF-SHA256` construction in this study is not
claimed to be X-Wing. AWS documents hybrid PQC TLS deployment [6] separately
from envelope encryption and DEK-only re-encryption [7]. These sources
establish the cryptographic and migration context; they do not prescribe a
retention-aware DEK migration scheduler or an on-chain audit boundary.

The HNDL framing is consistent with a long-term security-lifetime inequality
[8], cross-sector evidence that financial confidentiality horizons range from
years to decades [9], and a preprint analysis of rekeying economics for
transport protocols [10]. A systematic review of quantum-security policy
research [13], BIS's payment-system demonstration [14], and Korean financial
sector materials [25], [26] provide context rather than measurements of this
repository. None of these sources supplies the synthetic insurance ledger or
the retention-weighted exposure metric used here.

Three peer-reviewed research lines bound the design more directly. First,
work on cryptographic transition and agility argues that migration is an
inventory, prioritization, and engineering problem that has received little
systematic research [34], [35]; NIST's cryptographic-agility white paper
[36] turns this into organizational practice. This study addresses one narrow
piece of that agenda: the order in which long-retention records are
re-wrapped. Second, the key-rotation literature shows that the widely
deployed envelope (KEM/DEM) pattern, in which only the wrapped data key is
re-encrypted, does not provide full key rotation, because the data key and
payload ciphertext are unchanged [32]; updatable encryption achieves
stronger post-compromise guarantees at the cost of transforming the
ciphertext [33]. The DEK-only arms here intentionally accept that limitation
for cost reasons, and the A3 arm with payload rotation serves as the
control. Third, the hybrid-KEM literature defines when a combination of a
classical and a post-quantum KEM remains secure if either component holds
[38]; the local hybrid used here is measured for cost only and is not
analyzed against those notions. On the deletion side, secure-deletion
research [37] separates logical deletion from the removal of every physical
copy, which is the same boundary drawn for the registry in Section 2.4.
Finally, the ordering analysis relies on classical scheduling theory: Smith's
rule [29] and the complexity of flow-shop scheduling [30], [31].

The contribution claimed here is consequently systems-oriented and
empirical: a synthetic long-retention ledger, explicit exposure-window
metrics, an EDF and policy-aware comparison, a measured rewrap calibration,
and a crypto-shredding audit experiment with its evidence boundary. This
paper does not claim a new KEM, a new hybrid standard, a legal interpretation
of retention, or a proof of universal deletion. The hybrid combination is
treated as a local research construction, not as a standardized protocol.

Table 1 positions the study against the closest verified sources. The
comparison is by problem scope and evidence type; it is not a claim that the
external studies used the same hardware, ledger, cryptographic suite, or
metrics.

| Source | Primary scope | Evidence type | Boundary relative to this study |
|---|---|---|---|
| NIST IR 8547 final [2] | Organization-wide PQC transition | Standardization and migration guidance | Does not define record-level retention ordering or exposure-window metrics |
| NIST SP 800-227 [3] and SP 800-38D [4] | KEM and authenticated-encryption foundations | Standards guidance | Establish cryptographic building blocks, not the scheduler or policy model |
| X-Wing [5] and AWS hybrid TLS [6] | Hybrid PQC key exchange | Internet-Draft and vendor guidance | The local storage hybrid is not claimed to be a standardized X-Wing or TLS group |
| AWS envelope-encryption guidance [7] | DEK/KEK envelope encryption and DEK-only re-encryption | Operational guidance | Does not evaluate insurance retention classes, HNDL exposure areas, or on-chain evidence |
| Mosca [8], Baradziej [9], and Blanco-Romero et al. [10] | Long-term quantum risk and HNDL context | Conceptual, review, and preprint analyses | This study operationalizes the remaining-security horizon per synthetic record |
| Naranjo Cordero et al. [13] | Quantum-security policy research | Systematic review | Does not measure retention-aware migration or crypto-shredding |
| Lingala et al. [11] | ML-KEM in object-storage clients | **Performance benchmark (arXiv preprint)** | `arXiv:2610.21457` measures object-storage throughput and overhead, not HNDL migration ordering |
| Razzaq [12] | Enterprise database PQC envelope migration | **Analytical performance model** | This study adds local cryptographic measurement, repeated scheduler runs, and gas verification; Razzaq's model is not treated as a measurement |
| BIS Project Leap [14], FSEC [25], and KIRI [26] | Financial-sector PQC transition | Demonstration, press release, and institutional report | Address sector transition context, not long-retention storage records or this ledger's performance |
| Boneh and Lipton [15] | Revocable backups through key control | Foundational system design | Does not provide the present retention-aware scheduler or on-chain audit boundary |
| Joseph et al. [34], Ott et al. [35], and NIST CSWP 39 [36] | PQC transition and cryptographic agility | Peer-reviewed perspective, viewpoint, and NIST white paper | Frame migration as a prioritization problem; do not specify a record-level ordering or measure it |
| Everspaugh et al. [32] and Lehmann and Tackmann [33] | Key rotation and updatable encryption | Peer-reviewed cryptographic definitions and constructions | Show that DEK-only re-wrapping is not full key rotation; this study measures that cheaper path and keeps payload rotation as a control |
| Bindel et al. [38] | Hybrid KEM combiners | Peer-reviewed security analysis | The local X25519+ML-KEM-768 construction is not proven against these notions |
| Reardon et al. [37] | Secure data deletion | Peer-reviewed systematization | Supports the distinction between registry-level shredding and physical deletion of all copies |
| Smith [29], Garey et al. [30], and Pinedo [31] | Single-machine and flow-shop scheduling | Classical scheduling theory | Supply the WSPT ordering rule and the hardness of the mixed-bottleneck case used in Section 3.5 |
| Pavliv's SCDE [16] | Smart-contract data expiry and key shredding | Blockchain/GDPR design | This study adds insurance retention classes, ML-KEM wrapping, measured gas, and explicit evidence limitations |
| TeleZK-L2 [17] | Telehealth zk-SNARK Layer-2 verification with key shredding | Application framework | A crypto-shredding case, not a general archival migration or batch-ordering strategy |
| Ghaly et al. [18] | Cryptographic deletion audit | Cryptographic audit framework | This study intentionally uses a lower-cost commitment/state-transition evidence boundary rather than a deletion proof |
| EDPB Guidelines 02/2025 v2.0 [19] and GDPR Art. 17 [20] | Blockchain governance and erasure rights | EU regulatory guidance | Provide comparative governance constraints, not a Korean legal conclusion or migration experiment |
| Personal Information Protection Act Art. 21 [21] | Destruction and separation of retained personal data | Korean statutory text | Provides domestic context; this study does not conclude that crypto-shredding alone satisfies every legal duty |
| Financial Consumer Protection Act Enforcement Decree Art. 26 [22], Credit Information Act Art. 20-2 [23], and Commercial Act Art. 33 [24] | Korean retention structures | Korean statutory text | Motivate policy scenarios but do not establish a universal P5/P10/P30 schedule |
| Dominguez Anguiano and Parte [27], Chen et al. [28] | Insurance and health-insurance blockchain literature | Systematic/review studies | Provide application context, not the cryptographic or scheduler measurements here |

The SCDE work is the closest conceptual predecessor, but it is not a
substitute for the present evaluation: the research questions here concern
which records to migrate first, how the exposure window changes under an
expiry assumption, and what a local registry can and cannot evidence.
TeleZK-L2 is likewise not used as a scheduling baseline because its primary
contribution is a telehealth zk-SNARK Layer-2 framework with a key-shredding
section rather than an archival migration policy. The insurance literature
reviews [27], [28] motivate the application context but do not validate this
repository's synthetic workload or legal assumptions.

### 2.4 Crypto-shredding boundary

The M3 registry stores a ciphertext commitment described as
`HMAC-SHA256(salt, ciphertext)`, calculated off-chain. It stores neither the
salt/HMAC secret nor the plaintext, DEK, wrapped-DEK bytes, or payload
ciphertext. `shredPolicy` is permitted only after expiry and when legal hold
is disabled. It clears the on-chain wrapped-DEK commitment and moves the
record to the terminal shredded state, while retaining the ciphertext commitment for audit
verification.

This is an audit boundary, not a deletion theorem. EDPB Guidelines 02/2025
v2.0 [19] warn that on-chain identifiers and metadata can themselves be
personal data and recommend off-chain handling where retention or erasure
cannot be assured. GDPR Article 17 [20] is a comparative EU erasure norm;
the domestic statutory context is Personal Information Protection Act
Article 21 [21], including its non-recoverability language and statutory
retention exception. These sources do not turn the local experiment into a
legal-compliance finding. An on-chain `Shredded` event proves that the
controlled registry state changed. It cannot prove that a backup, HSM export,
memory dump, snapshot, or another external DEK copy does not exist. The M3
`decrypt_fail_after_controlled_dek_discard` result is therefore reported as
a controlled off-chain check, not as a mathematical proof of universal
irrecoverability.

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
for wrap and `55.05` microseconds for unwrap, the independent calibration
p50 of `130.75` microseconds for one rewrap service interval, and the
measured native wrapped-DEK size of `1148` bytes. The calibration measured
the actual `rewrap` call separately; it is not the sum of the wrap and
unwrap rows. The M2 IO rate of `5000000` bytes per second is explicitly
recorded as an **assumed model parameter**, not a hardware measurement.

The relevant run entries in `run_manifest.json` have `dirty: false`:

- M1: `20261205T080038Z-M1-microbench-n1000-warmup50`;
- M2 calibrated sweep: `20261205T090514Z-M2-n10000-seed42`;
- M2 repeated seeds: `20261205T090619Z-M2-repeat-seeds5`;
- M2 calibration: `20261205T090335Z-M2-calibration`;
- M3: `20261205T083449Z-M3-anvil`.

The independent Ubuntu M2 runtime replication is kept under
`paper/artifacts/m2_linux/` with its own `run_manifest.json`; the primary
replication run used commit `ec4d2a1` and recorded `dirty: false`.

The M1 benchmark used `N=1000` observations and `50` warm-up iterations per
operation. The calibrated M2 sweep used `N=10000` and seed `42`, with KMS
levels `50`, `200`, and `1000` QPS, worker levels `1` and `4`, and Q-day
scenarios `2030`, `2033`, `2035`, and `2040`. The repeat experiment used
seeds `42`, `43`, `44`, `45`, and `46` at Q-day `2033`, KMS `200` QPS, and
one worker. Continuous metrics use a 95% normal-approximation interval over
seeds; exclusion rates use a pooled Wilson 95% interval over synthetic
records. A separate robustness run used seeds `42`--`71` with the same
parameters and was not used to change the pre-registered five-seed decision
criteria. Paired effects use within-seed differences and the same normal
approximation. A separate C1 baseline orders every eligible record by
descending continuous remaining retention, without expiry exclusion or
payload rotation. The assumed IO rate was varied over `1`, `5`, `50`, and
`500` MB/s in a separate 30-seed sensitivity run; these are model scenarios,
not storage measurements. A separate local storage calibration used the
synthetic native ML-KEM envelope sizes, `1000` observations, `50` warm-ups,
and `fsync` on a Windows temporary filesystem; it was not substituted into
the M2 model because it is not an end-to-end storage benchmark. M3 used a
local Anvil chain with chain ID `31337` and record levels `1`, `100`, and
`1000`. Worker parallelism was separately varied between `1` and `4` at the
default QPS and IO parameters.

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

The scheduler models two KMS operations per eligible DEK migration, the
independently calibrated native rewrap service, a shared KMS rate, worker
availability, and a shared IO resource. The result is a deterministic
discrete-event **simulation**, not a second run of cryptographic operations
over `10000` real keys. The artifact therefore reports measured
cryptographic inputs, simulation outputs, and assumed scheduler parameters
separately.

For interpretation, C1 is also linked to a simple scheduling result. If every
eligible record has the same processing time `p`, one worker is available, and
the objective is the retention-weighted sum of completion times, the
classical adjacent-interchange argument for single-machine weighted
completion time [29], [31] orders records by descending `r_i`: for two adjacent
records `i` and `j`, placing `i` first is no worse whenever `r_i >= r_j`.
Thus C1 is an analytical comparator for that simplified objective. The full
M2 model has shared KMS and IO resources, worker contention, and an A3
rotation-dependent service footprint; C1 is therefore not claimed to be a
global optimum for the full simulator.

To test the expiry assumption, the repeat harness evaluates
`rho ∈ {0.0, 0.25, 0.5, 1.0}`, where `rho` is the fraction of
excluded-record exposure retained rather than set to zero. Thus `rho=0` is
the A2/A3 policy assumption, while `rho=1` treats the excluded records as
retaining their full modeled exposure.

### 3.4 M3 registry and Anvil measurement

The registry is compiled with Solidity `0.8.24` and tested with Foundry.
The Anvil runner deployed the registry locally and submitted register,
recordMigration, and shredPolicy transactions. It measured gas from local
receipts for `n = 1`, `100`, and `1000`. It also tested expiry rejection,
legal-hold rejection, commitment verification after shredding, and
controlled off-chain decryption failure after discarding the DEK reference.

A separate integrated runner (`crypto/aws_anvil_e2e.py`) migrated `10`
synthetic `256` KiB records with the real-cloud S3/KMS path of Section 4.6
and a `recordMigration` commitment on a freshly deployed registry, timing the
off-chain and on-chain segments inside one window per record; the protocol and
its results are reported in Section 4.8.

### 3.5 Analytical ordering basis: Smith's rule

The ordering question in M2 is a classical scheduling problem, and we use the
known result rather than claim a new one. If one pipeline stage is the
bottleneck for every eligible record (KMS-bound or IO-bound) and the
pipeline is reduced to that single stage, so that the completion time of a
record is the sum of the bottleneck processing times `p_i` of the records
scheduled up to and including it, then the retention-weighted exposure
objective is the single-machine total weighted completion time
`sum_i w_i C_i`. For that problem, Smith's weighted shortest-processing-time
(WSPT) rule [29], which orders records by non-increasing `w_i / p_i`, is
optimal over all `n!` orders; the standard proof is the adjacent pairwise
interchange argument [29], [31]. The repository restates this argument for
the migration notation in `paper/THEOREM_WSPT_OPTIMALITY.md` and checks it in
`tests/test_wspt_theorem.py` against exhaustive enumeration of `7!` orders
for `25` random instances of the single-stage model (zero gap). This check
confirms the implementation of the rule; it adds no new theory.

The reduction is the limit of the result. The full M2 model has non-bottleneck
head and tail times, shared resources, worker contention, and an
eligibility set; it is therefore not a single-machine problem, and Smith's
rule is not claimed to be optimal for it. When neither KMS nor IO dominates
for all records (for example, small and large objects mixed), the problem
contains the two-machine flow shop with a total-completion-time objective,
which is NP-hard [30]. This is why the small-N exact oracle (Appendix A.4)
is used to measure the empirical gap of the registered orderings rather than
to prove optimality at full scale.
## 4. Results

### 4.1 M1 envelope cost and rewrapping

The measured native ML-KEM rewrap p50 was `92.8` microseconds, compared with
`546.3499999999999` for RSA-2048-OAEP and `1708.95` for RSA-3072-OAEP. The
hybrid rewrap p50 was `198.9` microseconds. The hybrid wrapped DEK was
`1180` bytes, compared with `384` bytes for RSA-3072-OAEP; its total envelope
was `5312` bytes, compared with `4516` bytes for RSA-3072-OAEP.

The independent calibration artifact measured a native ML-KEM rewrap p50 of
`130.75` microseconds, a p95 of `265.42499999999995` microseconds, and a
mean of `153.6654` microseconds. Its ratio to the M1 rewrap p50 was
`1.4089439655172413`. We use the calibration p50 for scheduler CPU service
because it measures the same rewrap call as the modeled migration operation;
the original M1 row remains the five-suite microbenchmark result.

The M1 measurements support the storage distinction used in M2: changing
the wrapping representation changes the wrapped-DEK component while leaving
the `4132`-byte AES-GCM payload ciphertext component in the size table. The
payload ciphertext component is therefore not rewritten in the DEK-only
arms.

### 4.2 Exposure-window results

The following table reports the five-seed mean and 95% interval from
`m2_repeat_summary.csv` at Q-day `2033`, KMS `200` QPS, and one worker.
Continuous-metric intervals are normal-approximation intervals over the five
independent synthetic seeds; the exclusion-rate interval is the pooled Wilson
interval.

| Arm | Mean E_u | Mean E_w | E_w 95% interval | p95 completion mean | Makespan mean | Exclusion rate |
|---|---:|---:|---:|---:|---:|---:|
| A0 FIFO | 5.996172473956973 | 0.0005995880047237432 | 0.0005970055825605105–0.0006021704268869758 | 0.0011391648497389795 | 0.0011991145833326424 | 0 |
| A1 tiered | 5.996172473956973 | 0.0003312187126188771 | 0.0003298849340681331–0.0003325524911696211 | 0.0011391648497389795 | 0.0011991145833326424 | 0 |
| A2 expiry exclusion | 0.33867792291669013 | 0.00010291275535068542 | 0.00010252019065149317–0.00010330532004987767 | 0.00022498387369793613 | 0.0002849336072916812 | 0.76238 |
| A3 adaptive rotation | 0.36554786373380527 | 9.153272493178611e-05 | 9.085661597197506e-05–9.220883389159717e-05 | 0.00024486919467014447 | 0.0003226627133101811 | 0.76238 |
| B1 EDF | 5.996172473956973 | 0.0009540183561140567 | 0.0009535840281373277–0.0009544526840907857 | 0.0011391648497389795 | 0.0011991145833326424 | 0 |

The exclusion-rate Wilson interval for both A2 and A3 was
`0.7586291626281993`--`0.7660905221089829`. A0 provides the model
cross-check: its calibrated-sweep artifact value for `E_w / makespan` is
`0.5007275759655619`, close to the FIFO coefficient check. A1 changes
ordering but not total work, so its makespan and unweighted exposure remain
the same in this slice while its retention-weighted exposure decreases. The
artifact-derived H2 observed relative reduction is
`0.4461512311087882`.

B1 is an important negative baseline: earliest expiry alone is not equivalent
to the retention-class policy and produced a higher E_w than A0 in this
synthetic ledger. A2 changes the eligible set. In the representative seed
`42`, its exclusion rate is `0.7634`, its KMS operation count is `4732`, and
its retention-weighted exposure is `0.00010280097097741967`. The
artifact-derived H3 observed relative reduction from A1 is
`0.6908680967318104`. This is a conditional policy result, not a claim that
records expiring before Q-day are universally safe to leave under a legacy
wrapper.

A3 has the same eligible count as A2 but rewrites the payload. In seed `42`,
its retention-weighted exposure is `9.023420284773591e-05` days, while its
makespan is `0.0003201247280092554` days rather than A2's
`0.0002837105104166813` days. The adaptive arm rewrote `18447110` bytes,
including `15730942` payload bytes; A2 rewrote `2716168` bytes and no payload
bytes. This separates a lower exposure metric from a higher storage rewrite
burden.

### 4.3 KMS and storage load

The following rows are from `m2_bottleneck.csv` for Q-day `2033`. A0 and A1
have the same resource load because both migrate all `10000` records.

| Arm | KMS QPS | Workers | KMS ops | Rewrite bytes | Makespan days | KMS wait p95 ms | KMS util % | CPU util % | IO util % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A0 | 50 | 1 | 20000 | 11480000 | 0.004671336805555084 | 0.0 | 99.107168297609 | 0.3239565563728177 | 0.5688751460282195 |
| A0 | 200 | 1 | 20000 | 11480000 | 0.0011991145833326424 | 0.0 | 96.52183565232606 | 1.2620230011541953 | 2.2161413465771878 |
| A0 | 1000 | 1 | 20000 | 11480000 | 0.0002731886574075531 | 0.0 | 84.73319634795405 | 5.5394327112476365 | 9.727370940744166 |
| A0 | 50 | 4 | 20000 | 11480000 | 0.0046296338003463675 | 119.63965000003896 | 99.99990991259962 | 0.08171867638170457 | 0.5739994828982652 |
| A0 | 200 | 4 | 20000 | 11480000 | 0.0011574115781247862 | 29.639650000021334 | 99.99963965131698 | 0.3268738221102507 | 2.2959917263940115 |
| A0 | 1000 | 4 | 20000 | 11480000 | 0.00023148565219909098 | 5.639650000006213 | 99.99819828245514 | 1.6343455531789177 | 11.479793162824718 |
| A2 | 200 | 1 | 4732 | 2716168 | 0.0002837105104166813 | 0.0 | 96.52183565226547 | 1.262023001153441 | 2.216141346576029 |
| A3 | 200 | 1 | 4732 | 18447110 | 0.0003201247280092554 | 0.0 | 85.54246786729804 | 1.118467767364984 | 13.339064365338194 |
| B1 | 200 | 1 | 20000 | 11480000 | 0.0011991145833326424 | 0.0 | 96.52183565232606 | 1.2620230011541953 | 2.2161413465771878 |

The KMS rate remains the dominant modeled resource in the one-worker A0
cases: the KMS utilization entries are `99.107168297609`,
`96.52183565232606`, and `84.73319634795405` percent for QPS `50`, `200`,
and `1000`, respectively. With four workers, the scheduler exposes modeled
KMS queue waiting, including `119.63965000003896` milliseconds at QPS `50`.
The A3 IO utilization is `13.339064365338194` percent in the selected slice,
higher than A2's `2.2161413465760296` percent because payload bytes are
rewritten. These are scheduler outputs under the recorded assumed IO rate,
not measurements of a production storage system.

### 4.4 Q-day sensitivity

The Q-day sensitivity file keeps KMS at `200` QPS and workers at `1`. A0 and
A1 have no exclusions, so their values remain unchanged across the recorded
Q-day scenarios. A2 and A3 respond to the eligible set:

| Q-day | A2 eligible | A2 excluded | A2 exclusion rate | A2 E_w | A3 E_w |
|---:|---:|---:|---:|---:|---:|
| 2030 | 3599 | 6401 | 0.6401 | 0.00014116006566628668 | 0.0001329906851328778 |
| 2033 | 2366 | 7634 | 0.7634 | 0.00010280097097741967 | 9.023420284773591e-05 |
| 2035 | 1998 | 8002 | 0.8002 | 9.253258764005681e-05 | 7.80304900426026e-05 |
| 2040 | 1910 | 8090 | 0.809 | 8.55679149327322e-05 | 7.397759967791536e-05 |

This sensitivity is not a forecast of Q-day. It shows how the result changes
when the assumed scenario boundary changes. In particular, the policy
benefit of A2 depends on treating records at or before the boundary as
outside the HNDL-loss set.

### 4.5 Repetition, paired effects, and residual-confidentiality sensitivity

The repeat artifacts provide an uncertainty estimate that is absent from a
single deterministic seed. Across seeds `42`--`46`, the A0 E_w interval was
`0.0005970055825605105`--`0.0006021704268869758`, while A1's was
`0.0003298849340681331`--`0.0003325524911696211`. A2's interval was
`0.00010252019065149317`--`0.00010330532004987767`, and A3's was
`9.085661597197506e-05`--`9.220883389159717e-05`. The B1 EDF interval was
`0.0009535840281373277`--`0.0009544526840907857`.

As a broader deterministic robustness check, the same pipeline was run over
30 seeds (`42`--`71`). This is not an independent hardware replication and
does not turn the synthetic ledger into population data; it tests whether the
arm ordering is an artifact of the five pre-registered seeds.

| Arm | 30-seed mean E_w | 95% interval | Exclusion rate | Wilson 95% interval |
|---|---:|---:|---:|---:|
| A0 FIFO | 0.0005994410126541649 | 0.0005979761049378474–0.0006009059203704823 | 0 | 0–1.2805169358871303e-05 |
| A1 tiered | 0.000331854372659717 | 0.0003313705520299491–0.00033233819328948495 | 0 | 0–1.2805169358871303e-05 |
| A2 expiry exclusion | 0.00010298410425988334 | 0.00010282296450855091–0.00010314524401121576 | 0.7616966666666667 | 0.7601687370696288–0.76321789412343 |
| A3 adaptive rotation | 9.139264448687126e-05 | 9.118028890732386e-05–9.160500006641865e-05 | 0.7616966666666667 | 0.7601687370696288–0.76321789412343 |
| B1 EDF | 0.0009533544567343652 | 0.0009529836542733964–0.0009537252591953339 | 0 | 0–1.2805169358871303e-05 |

The broader run preserves the primary conclusion: A1 remains below A0,
A2 and A3 remain below A1 under the expiry assumption, and B1 remains above
A0 in this synthetic workload. Because all 30 seeds are generated by the
same ledger model on the same host, this is a robustness interval rather than
a claim of external generalizability.

To quantify paired arm differences, the analysis also compares each arm with
the same seed's reference arm. The reported effect is the relative reduction
`(reference - comparison) / reference`; positive values indicate lower
exposure than the reference.

| Comparison | Mean relative E_w reduction | Paired 95% interval |
|---|---:|---:|
| A1 versus A0 | 0.44637011855989844 | 0.4448651800965276–0.4478750570232693 |
| A2 versus A1 | 0.6896664414561678 | 0.6890426008493568–0.6902902820629789 |
| A3 versus A1 | 0.7245936211100769 | 0.723741213501072–0.7254460287190817 |
| B1 versus A0 | -0.5904777808824426 | -0.594429166258579–-0.5865263955063063 |

These intervals use normal approximation over paired seed differences. They
describe robustness of this synthetic experiment, not a significance claim
for production insurers or a randomly sampled population.

As a distribution-free sensitivity check, the same paired effects were
resampled 10,000 times with replacement over the 30 seed pairs. For `E_w`,
the percentile-bootstrap intervals were `0.4448850154764386`--`0.44787505450827264`
for A1 versus A0, `0.6890383582214253`--`0.6902564189932289` for A2 versus
A1, `0.7237566654630812`--`0.7254087983225289` for A3 versus A1, and
`-0.5944094973569994`--`-0.5866846063303253` for B1 versus A0. The C1 versus
A1 interval was `0.25840907820658887`--`0.25975027886239205`. These intervals
are robustness intervals over deterministic synthetic seed pairs, not
population inference or p-values; they preserve the direction of the
normal-approximation results. The bootstrap seed was `20261205`, and the
complete multi-metric artifact is `m2_bootstrap_effects.csv`.

The separate continuous-priority baseline C1 had a 30-seed mean `E_w` of
`0.000245880038056895` with a 95% interval of
`0.00024550923559592605`--`0.00024625084051786396`. Relative to A1, its
paired mean reduction was `0.25907050478496674`, with a 95% interval of
`0.25838718715976794`--`0.25975382241016554`. C1 is not a new
pre-registered hypothesis or a claim of global optimality; it is a stronger
continuous-risk comparator showing that the practical class-tiered A1 policy
leaves room for further scheduling optimization.

The residual-confidentiality sensitivity is reported separately because it
changes the policy interpretation rather than the scheduler's service time.
For seed `42`, Q-day `2033`, KMS `200` QPS, and one worker:

| Residual fraction rho | A2 effective E_w | A3 effective E_w |
|---:|---:|---:|
| 0.0 | 0.00010280097097742004 | 9.023420284773575e-05 |
| 0.25 | 0.00012369462127393146 | 0.0001138095512141673 |
| 0.5 | 0.0001445882715704438 | 0.00013738489958059843 |
| 1.0 | 0.0001863755721634659 | 0.00018453559631345987 |

At `rho=0`, excluded records contribute zero modeled exposure, matching the
policy assumption. As `rho` increases, the apparent benefit of exclusion
shrinks; at `rho=1`, excluded records retain their full modeled exposure.
This sensitivity prevents the A2 result from being read as a cryptographic
or legal conclusion.

### 4.6 Real-cloud AWS KMS and S3 envelope-migration benchmark (`ap-northeast-2`)

To ground the modeled KMS and storage parameters in operational cloud
infrastructure, we executed `crypto/aws_bench.py` in AWS `ap-northeast-2`
(Seoul) on a clean commit (`dirty=false`, `boto3 1.45.0`,
`botocore 1.45.0`, `cryptography 46.0.3`, recorded in
`paper/artifacts/aws_bench_manifest.json` and verified by `SHA256SUMS_aws`).
Temporary KMS symmetric keys (`SYMMETRIC_DEFAULT`) and a temporary S3
bucket were provisioned for the run and cleaned up immediately afterward
(S3 bucket deleted; KMS keys scheduled for 7-day deletion).

Across `100` measured calls per operation (`10` warm-up calls discarded),
AWS KMS API latencies were dominated by network and HSM round-trip time,
three orders of magnitude above local CPU ML-KEM-768 wrapping:

| KMS Operation (`ap-northeast-2`, N=100) | Mean (ms) | Stddev (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | --- | --- | --- | --- | --- |
| `GenerateDataKey` | 122.638 | 26.718 | 119.259 | 124.754 | 128.609 |
| `Encrypt` | 127.904 | 26.344 | 125.192 | 126.128 | 129.000 |
| `Decrypt` | 127.772 | 26.007 | 125.265 | 126.054 | 129.340 |
| `ReEncrypt` | 125.640 | 25.034 | 124.610 | 126.363 | 131.619 |

A single `ReEncrypt` call (`124.610` ms p50) cuts KMS round-trip latency in
half compared to the `Decrypt` + `GenerateDataKey` pair (`244.524` ms
combined p50) required by full-payload rotation. Because `ap-northeast-2`
KMS `ReEncrypt` uses standard `SYMMETRIC_DEFAULT` HSM keys (~`125` ms),
this network and HSM round-trip latency is three orders of magnitude larger
than local ML-KEM-768 CPU re-wrapping (`~0.13` ms), confirming that
cloud KMS round-trips—not PQC polynomial arithmetic—dominate migration
service time.

Across `4 KiB`, `256 KiB`, and `4 MiB` S3 objects (`20` measured trials and
`3` warm-up trials per mode/size), we compared `full_payload_rotation`
(`GetObject` + `Decrypt` + `GenerateDataKey` + AES-256-GCM re-encrypt +
`PutObject`), `sidecar_dek_rewrap` (`1 KiB` `.dek` sidecar `GetObject` +
`ReEncrypt` + `PutObject`), and `metadata_copy_rewrap` (`HeadObject` +
`ReEncrypt` + server-side `CopyObject` with `MetadataDirective='REPLACE'`):

| Payload Size | Mode | p50 (ms) | Mean (ms) | p95 (ms) | Get/Head p50 (ms) | KMS p50 (ms) | Put/Copy p50 (ms) | Throughput p50 (MiB/s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 4 KiB | `full_payload_rotation` | 642.163 | 642.843 | 650.072 | 140.116 | 238.732 | 263.156 | 0.0061 |
| 4 KiB | `sidecar_dek_rewrap` | 537.868 | 561.295 | 788.729 | 140.549 | 125.677 | 266.954 | 0.0073 |
| 4 KiB | `metadata_copy_rewrap` | 442.881 | 442.900 | 448.883 | 138.169 | 125.466 | 179.279 | 0.0088 |
| 256 KiB | `full_payload_rotation` | 669.450 | 778.719 | 1074.412 | 144.522 | 250.064 | 273.825 | 0.3734 |
| 256 KiB | `sidecar_dek_rewrap` | 535.268 | 548.600 | 558.973 | 141.473 | 126.111 | 267.132 | 0.4671 |
| 256 KiB | `metadata_copy_rewrap` | 454.824 | 468.849 | 502.870 | 139.462 | 127.003 | 187.306 | 0.5497 |
| 4 MiB | `full_payload_rotation` | 937.796 | 957.959 | 1046.635 | 271.730 | 253.126 | 409.675 | 4.2653 |
| 4 MiB | `sidecar_dek_rewrap` | 526.236 | 525.085 | 531.667 | 136.412 | 126.485 | 261.206 | 7.6012 |
| 4 MiB | `metadata_copy_rewrap` | 489.786 | 506.697 | 536.302 | 131.955 | 127.932 | 228.274 | 8.1668 |

Over a $1024\times$ payload expansion (`4 KiB` to `4 MiB`), both DEK-only
modes exhibit $O(1)$ latency (`537.87` to `526.24` ms for sidecar;
`442.88` to `489.79` ms for metadata copy), whereas `full_payload_rotation`
scales with payload transfer (`642.16` to `937.80` ms), yielding a
`1.78x`--`1.91x` speedup for DEK-only migration at `4 MiB`.

### 4.7 Registry gas and shredding verification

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
- state after shredding: `3` (the terminal shredded state);
- `shred_ok`: `true`;
- ciphertext commitment still verifies: `true`;
- controlled decryption failure after DEK-reference discard: `true`;
- pre-expiry shredding rejected: `true`;
- legal-hold shredding rejected: `true`.

The fact that the ciphertext commitment still verifies after shredding is
intentional. It supports integrity/audit lookup; it is not evidence that the
ciphertext remains decryptable or that all off-chain key copies are gone.

### 4.8 Integrated off-chain (AWS KMS/S3) and on-chain (Anvil) end-to-end benchmark

Sections 4.6 and 4.7 measure the two halves of one migration separately:
real-cloud KMS/S3 round trips, and local EVM gas. To test whether they
compose, `crypto/aws_anvil_e2e.py` migrated `10` synthetic `256` KiB
insurance records end to end in real AWS `ap-northeast-2` while committing
each migration to an `EncryptedPolicyRegistry` deployed on a local Foundry
Anvil chain (chain ID `31337`, Solidity `0.8.24`, optimizer runs `200`). The
run is sealed on the clean script commit `a8ee929` (`dirty=false`) and its
artifacts are verified by `SHA256SUMS_e2e`. All temporary resources were
removed immediately afterward: `24` S3 objects and the run bucket were
deleted (bucket head request then fails), and both temporary KMS keys are
`PendingDeletion` with a 7-day window, recorded in
`aws_anvil_e2e_manifest.json`.

Each record is registered on chain first (`register` with an off-chain
HMAC-SHA256 ciphertext commitment whose salt never leaves the host) and then
migrated inside a single timed window: S3 `GetObject` of the `1` KiB `.dek`
sidecar envelope, AWS KMS `ReEncrypt` from the source key to the target key,
S3 `PutObject` of the re-wrapped sidecar, HMAC-SHA256(salt, envelope)
commitment derivation, and a signed `recordMigration` transaction submitted
over JSON-RPC (`cast mktx` for build and sign, `eth_sendRawTransaction` for
submission, `eth_getTransactionReceipt` for confirmation). Two warm-up
records were migrated first and excluded from the statistics; `10` measured
records follow. The E2E total is `off-chain + commitment + on-chain`. An
optional payload SHA-256 re-derivation (`0.154` ms mean) is recorded but
excluded from the total. After migration, every record was verified outside
the timing windows: on-chain state `MIGRATED`, stored `wrappedDekHash` equal
to the submitted commitment, the re-wrapped DEK decrypting under the target
key to the original DEK, and the payload decrypting to the original
plaintext, `10`/`10` in each check.

Table 4.8a decomposes the per-record E2E migration (`N = 10`, `256` KiB
payload, sidecar DEK re-wrap path); all values are copied from
`aws_anvil_e2e_summary.csv`.

| Segment | Mean (ms) | Stddev (ms) | p50 (ms) | p95 (ms) | Share of mean E2E |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Total E2E per record** | 544.190 | 4.353 | 544.382 | 550.029 | 100.00% |
| Off-chain (AWS) subtotal | 523.407 | 5.035 | 525.727 | 528.275 | 96.18% |
| of which S3 `GetObject` (`.dek` sidecar) | 137.699 | 4.819 | 138.661 | 143.340 | 25.30% |
| of which KMS `ReEncrypt` | 124.575 | 0.362 | 124.578 | 125.106 | 22.89% |
| of which S3 `PutObject` (`.dek` sidecar) | 261.134 | 3.331 | 260.261 | 266.449 | 47.99% |
| Commitment derivation (HMAC-SHA256) | 0.033 | 0.001 | 0.033 | 0.034 | 0.01% |
| On-chain (EVM) subtotal | 20.570 | 2.562 | 20.002 | 25.012 | 3.78% |
| of which client build and sign (`cast mktx`) | 18.858 | 2.461 | 18.431 | 23.119 | 3.47% |
| of which `eth_sendRawTransaction` | 1.129 | 0.181 | 1.053 | 1.460 | 0.21% |
| of which receipt confirmation | 0.583 | 0.079 | 0.558 | 0.705 | 0.11% |
| Payload SHA-256 (outside E2E window) | 0.154 | 0.045 | 0.127 | 0.224 | not counted |

Table 4.8b reports the gas of the measured on-chain transaction in the same
run (`aws_anvil_e2e_summary.csv`).

| `recordMigration` gas (`N = 10`) | Value |
| --- | ---: |
| Mean | 52,112.8 |
| Stddev | 8.39 |
| p50 | 52,114 |
| Minimum | 52,096 |
| Maximum | 52,120 |
| Observed span | 24 gas (0.046% of mean) |

Three observations follow. First, in this sidecar path the E2E per-record
cost is almost entirely AWS network and service time: the two S3 round trips
alone account for `73.29%` of the total (`261` `PutObject` and `138`
`GetObject` ms), and KMS `ReEncrypt` adds `22.89%`, so `96.18%` of a
migration is off-chain. The registry therefore adds auditability at about
`4%` of the per-record cost, and its gas is not the binding constraint at one
worker. Second, the on-chain segment is dominated by client-side transaction
construction and signing (`18.858` of `20.570` ms); Anvil includes the
transaction in the same RPC call, so confirmation itself costs `0.583` ms.
This decomposition means the measured `3.78%` share is a local-client upper
bound for the on-chain portion rather than a chain-execution cost. Third, the
migration gas is stable across the run: a `24`-gas spread over `10`
transactions (`0.046%` of the mean), consistent with the `52,120` gas row of
Section 4.7, where the small variation comes from zero-byte refunds in the
stored commitment word.

The composed off-chain latency agrees with the independent Section 4.6 run
at the same payload size: `137.70` versus `141.47` ms for `GetObject`,
`124.58` versus `126.11` ms for `ReEncrypt`, and `261.13` versus `267.13` ms
for `PutObject` (p50, `256` KiB `sidecar_dek_rewrap`), i.e. within `4%`
despite a different run, bucket, and host session. This agreement is the
strongest evidence in this study that the off-chain cost is a stable service
property and not a measurement artifact.

The claim is bounded: one run of `10` records at `256` KiB on the sidecar
path, one host, and a single-node local chain whose blocks are mined on
submission. Public-testnet block times, mempool queueing, multi-node
propagation, and gas-price bidding are not measured here, and the client-side
signing term is a local-subprocess measurement.

### 4.9 Pre-registered hypothesis decisions

The artifact-derived decisions in `hypotheses.json` accept H1 through H5 for
the recorded experiment. H1 observed a DEK-only rewrite ratio of `1.0` to
`N` times the measured wrapped-DEK size and a makespan ratio of
`1.0360349999994032` to the `2N/K` reference. H2 observed an A0-relative
`E_w` reduction of `0.4461512311087882`. H3 observed an A1-relative
reduction of `0.6908680967318104` with an A2 exclusion rate of `0.7634`.
H4 observed a register gas spread of `0.00016465422612513722`, a maximum
shred gas of `31634`, and a minimum register gas of `72870`. H5 observed a
hybrid-to-RSA-3072 wrapped-size ratio of `3.0729166666666665` and a native
rewrap-p50 ratio of `0.11638725533222154`.

These are decisions against pre-registered criteria, not universal
performance claims. In particular, H2 and H3 are conditional on the
synthetic ledger and policy model, H4 is local Anvil gas, and H5 uses the
recorded native M1 rows only.

### 4.10 Summary of supplementary analyses

Appendix A reports nine further analyses that test how far the results above
depend on modeling choices. Their main findings are as follows; all values
are copied from the cited appendix sections and artifacts.

- **Assumed IO rate (A.1) and KMS-QPS by IO (A.5):** A1, A2, and C1 keep their
  relative order in every scenario, but A3 is not uniformly better than A2:
  at `1` MB/s A3 is above A2, and the crossover depends on KMS capacity.
- **Local storage calibration and end-to-end storage benchmark (A.2, A.3):**
  the DEK-only rewrap writes `1148` bytes for both `4096`- and
  `262144`-byte payloads, whereas rotation writes the complete envelope; the
  Ubuntu execution environment reproduces this byte-level distinction.
- **Small-N exact oracle (A.4):** C1 matched the enumerated optimum in all
  20 runs; A1 and A3 show nonzero gaps, so they are practical policy rules,
  not exact optimizers.
- **Workers (A.6) and workload scale (A.7):** the exposure ranking
  A3 < A2 < C1 < A1 < A0 is unchanged at one and four workers and from
  `N=1000` to `N=100000`.
- **Workload profiles (A.8):** A3 remains lowest in three of five synthetic
  profiles but is above A2 in the payload-heavy and recent-record profiles.
- **Independent Ubuntu M2 runtime (A.9):** `24` of `26` paired deterministic
  CSV outputs were byte-identical; the two differences were host-specific
  wall-time columns.
## 5. Discussion

### 5.1 What re-wrapping does and does not do

The M2 results show why ordering matters even when total work is unchanged.
A1 moves long-retention records earlier and lowers `E_w` while preserving the
A0 total work in the selected scenario. This is a reduction in future
exposure-window area. It is not retroactive recovery: an adversary that
already harvested the old wrapped DEK retains that copy, and a later
cryptanalytic transition may still affect it.

The B1 result qualifies the scheduling claim. Earliest expiry is not a
universally good proxy for HNDL risk: without retention-class ordering, it
performed worse than FIFO in this synthetic ledger. The relevant design
choice is therefore not simply “sort by date,” but to define the risk weight
and the policy-eligible set explicitly. The C1 comparator further shows that
the discrete P30/P10/P5 policy is a practical heuristic rather than an
optimality result: a continuous remaining-retention order performed better in
the same synthetic workload. This observation motivates optimization and
domain-specific constraints as future work.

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
measurements. The IO sensitivity makes the tradeoff explicit: at the lowest
assumed rate, A3 loses its advantage over A2. A deployment decision therefore
requires a storage-throughput estimate rather than treating payload rotation
as universally beneficial. The two-factor sensitivity further shows that the
crossover depends on KMS capacity: increasing QPS can make payload IO the
binding constraint, while low QPS can hide that penalty behind KMS service
time. A deployment decision therefore requires both a storage-throughput and
KMS-capacity estimate. The local calibration is useful as a host-specific
sanity check, but its temporary-filesystem scope prevents direct substitution
for an operational storage benchmark.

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
deterministic scheduler simulation driven by an independent native rewrap
calibration and assumed IO rates; while Section 4.6 grounds individual KMS
and S3 operation latencies in real AWS `ap-northeast-2` measurements, no
multi-thousand-record fleet migration was executed on live cloud accounts.
The real-cloud evidence is therefore limited to `100` calls per KMS
operation, `20` trials per S3 mode and size, and one integrated run of `10`
records (Section 4.8). Third, the 30-seed robustness and IO sensitivity runs provide
model robustness, not a population-level statistical guarantee. Fourth, the
local storage calibration and scale wall times are temporary-filesystem/
implementation measurements; the Ubuntu VM is an independent execution
environment but not an independent physical-hardware replication, and its
latency rows are not pooled with Windows. Fifth, the M1 native and
pure-Python latency paths must not be interpreted as an algorithm-only
comparison. Sixth, local Anvil gas is sensitive to compiler, optimizer, and
execution configuration and is not a mainnet gas forecast. Seventh, the
independent workload profiles are designed scenarios rather than empirical
insurance-record distributions. Eighth, the integrated E2E measurement of
Section 4.8 covers `10` records of one size (`256` KiB) on the sidecar path
in a single run: multi-node public-testnet propagation latency, block times,
mempool queueing, and gas-price bidding remain unmeasured, and the on-chain
share reported there includes local client-side signing rather than chain
execution alone. Finally, the
local hybrid combination uses X25519, ML-KEM-768, and HKDF-SHA256 as recorded
in the repository; its standardization status remains unresolved and the
construction is not presented as a standardized protocol. Its combiner is
not analyzed here against the hybrid-KEM security notions of Bindel et al.
[38].

Two further boundaries follow from the key-rotation literature. DEK-only
re-wrapping keeps the same DEK, so it is not key rotation in the sense of
Everspaugh et al. [32]: an adversary who already holds the DEK, or who later
recovers it from a harvested legacy wrapping, can still decrypt the
unchanged payload ciphertext. This is the reason the A3 arm with payload
rotation is retained as a control, and why the exposure metric counts only
future harvests. Updatable-encryption schemes [33] would offer stronger
post-compromise guarantees but are outside the scope of this experiment.

A larger validation would need the following, none of which was run for
this manuscript: (i) a fleet of at least several thousand synthetic records
in object storage, migrated with several concurrent workers under the
account's KMS request quotas, so that the M2 queueing outputs can be
compared with observed completion-time curves; (ii) repeated runs on
separate days and, ideally, more than one region to separate service
variance from host variance; (iii) a public test network or a multi-node
private chain to measure inclusion latency and gas-price effects; and
(iv) a written cost and clean-up plan for temporary keys and buckets,
consistent with the synthetic-data-only rule of this study.

## 6. Conclusion

The committed M1-M3, calibration, and repeated-simulation artifacts support
three bounded conclusions. First,
native ML-KEM-768 and the local hybrid construction can be integrated into
an AES-GCM envelope that re-wraps the DEK without rewriting the payload.
Second, retention-aware ordering narrows the modeled future exposure window,
while expiry exclusion adds a larger conditional reduction only under its
explicit policy assumption. Third, a local registry can record migration and
controlled shredding transitions at approximately stable gas across the
tested record levels, while preserving a commitment for audit verification.
The continuous C1 check indicates that A1 should be interpreted as a
transparent policy heuristic, not an optimal scheduler.
The workload-scale experiment preserved the exposure ranking from `N=1000`
through `N=100000`, while the A3 equivalence check separated the scalable
implementation path from the original adaptive reference routine.
The independent workload profiles further show that A3 is conditional: it
loses to A2 when payload rotation becomes the dominant modeled cost.
The independent Ubuntu M2 runtime reproduced the primary exposure ordering
and deterministic policy outputs, while confirming that scale wall time is
host-specific rather than a portable capacity claim.

These conclusions do not claim retroactive protection against harvested
copies, legal validity of the retention policy, or mathematical proof of
deletion. Section 4.6 validates single-record KMS and S3 envelope latencies
in AWS `ap-northeast-2`, Section 4.8 measures the composed off-chain and
on-chain migration path (`544.19` ms per record, `96.18%` of it off-chain,
`52,112.8` gas on chain) on a local registry, and Section 3.5 applies
Smith's rule to identify the single-bottleneck regimes in which WSPT ordering
is optimal. Full-scale production
fleet validation, multi-node public-testnet propagation latency, and
empirical insurer workload calibration remain the next step, within the
explicit residual-risk and audit boundaries.

## Appendix A. Supplementary sensitivity and replication results

This appendix contains the sensitivity and replication analyses summarized in
Section 4.10. They are reported in full because they bound the main claims,
but none of them changes the primary exposure ordering of Section 4.2.

### A.1 IO-parameter sensitivity

The default M2 IO rate is an assumed model parameter. To test whether the
policy ranking depended on that assumption, the same 30 seeds were evaluated
at four IO rates while holding Q-day `2033`, KMS `200` QPS, and one worker
constant. Values below are 30-seed means; the full intervals are in
`m2_io_sensitivity_summary.csv`.

| Assumed IO rate (MB/s) | A1 E_w | A2 E_w | A3 E_w | C1 E_w | A3 IO utilization (%) |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.0003612718205114781 | 0.00011211319751949828 | 0.00012328102177990716 | 0.000267676234802332 | 43.63004789174114 |
| 5 | 0.000331854372659717 | 0.00010298410425988334 | 9.139264448687126e-05 | 0.000245880038056895 | 13.406519240576317 |
| 50 | 0.0003252354468931039 | 0.00010093005827646792 | 8.421775959593842e-05 | 0.00024097589378918976 | 1.5246946269121022 |
| 500 | 0.00032457355431644565 | 0.0001007246536781255 | 8.35002711068453e-05 | 0.0002404854793624154 | 0.15459180855292717 |

The main qualitative result is conditional: A3 is below A2 at `5` MB/s and
above A2 at `1` MB/s because payload rewriting becomes more costly under the
slower assumed storage rate. A1, A2, and C1 preserve their relative ordering
across all four scenarios. Thus A3 is a storage-dependent optimization, not
a uniformly superior policy.

### A.2 Local synthetic-envelope storage calibration

The storage calibration measured actual local file operations using only
synthetic ciphertext and wrapped-DEK bytes sized from the native M1 artifact.
DEK-only re-wrapping updated the wrapped-DEK region in place; rotation wrote a
complete temporary envelope and atomically replaced the original.

| Operation | Logical rewrite bytes | File-write bytes | p50 (µs) | p95 (µs) | Logical throughput at p50 (MiB/s) |
|---|---:|---:|---:|---:|---:|
| DEK-only in-place | 1148 | 1148 | 3968.8500000000004 | 5010.110000000001 | 0.2758527319587223 |
| Payload rotation + atomic replace | 5280 | 5280 | 3855.55 | 4609.084999999999 | 1.3060135105562112 |

These values characterize this host's temporary filesystem, buffering, and
`fsync` behavior for the synthetic fixture. They do not estimate production
object storage, a vendor KMS, or a durable storage service. The calibration
nevertheless confirms that DEK-only and payload rotation have distinct write
paths and should not be represented by one universal IO assumption.

### A.3 End-to-end envelope storage benchmark

The byte-level calibration was supplemented with an end-to-end benchmark that
called the repository's actual `seal`, `rewrap`, `rotate`, and
`open_envelope` paths. It covered RSA-3072-OAEP, native ML-KEM-768, and the
local X25519+ML-KEM hybrid, with synthetic plaintext sizes of `4096` and
`262144` bytes. Each of the 18 suite-size-operation conditions used `1000`
measurements after `50` warm-ups, `fsync`, and post-run decryption
verification.

The native ML-KEM rows below show the storage distinction directly. The
complete suite comparison is in `m1_storage_e2e.csv`.

| Operation | Payload bytes | p50 (µs) | p95 (µs) | File-write bytes | Verification |
|---|---:|---:|---:|---:|---|
| Seal + atomic write | 4096 | 4189.85 | 5405.9 | 5321 | true |
| DEK-only rewrap in place | 4096 | 10034.349999999999 | 15001.835000000001 | 1148 | true |
| Payload rotation + atomic replace | 4096 | 12851.15 | 17191.635 | 5321 | true |
| Seal + atomic write | 262144 | 5282.5 | 6752.25 | 263369 | true |
| DEK-only rewrap in place | 262144 | 12869.1 | 16984.895 | 1148 | true |
| Payload rotation + atomic replace | 262144 | 14126.15 | 18894.804999999997 | 263369 | true |

The measured rewrap file write remains `1148` bytes for both payload sizes,
whereas rotation writes the complete `263369`-byte envelope at the larger
payload size. This is an actual cryptographic-and-file-path validation of the
DEK-only storage claim, but it remains a single-host temporary-filesystem
benchmark rather than an operational object-storage or KMS benchmark.

#### Independent Ubuntu execution environment

To reduce dependence on one operating-system execution environment, the same
18-condition benchmark was rerun in an Ubuntu 24.04.5 LTS virtual machine at
commit `77a4f67`. The run used Python `3.12.3`, four virtual CPUs, native
`cryptography` ML-KEM-768, 50 warm-ups, 1,000 measurements per condition,
`fsync`, and post-run decryption verification. The result is preserved
separately in `m1_storage_e2e_linux.csv` and `m1_storage_e2e_linux.json`; all
18 rows passed verification.

| Operation | Payload bytes | p50 (µs) | p95 (µs) | File-write bytes | Verification |
|---|---:|---:|---:|---:|---|
| Seal + atomic write | 4096 | 5130.9815 | 8610.918549999999 | 5321 | true |
| DEK-only rewrap in place | 4096 | 5268.6965 | 7713.468349999999 | 1148 | true |
| Payload rotation + atomic replace | 4096 | 5109.5905 | 8247.5455 | 5321 | true |
| Seal + atomic write | 262144 | 6455.9015 | 9157.64125 | 263369 | true |
| DEK-only rewrap in place | 262144 | 5313.5425 | 7754.1633999999995 | 1148 | true |
| Payload rotation + atomic replace | 262144 | 6636.5785 | 9314.91405 | 263369 | true |

This is an independent execution environment, not an independent physical
hardware replication: the VM ran on the same Windows host. The Windows and
Linux latency distributions are therefore kept separate and are not pooled.
The Linux run reproduces the byte-level distinction between DEK-only rewrap
and payload rotation, while the storage result remains specific to each
temporary filesystem.

### A.4 Small-N exact scheduling oracle

To distinguish a policy heuristic from an ordering artifact, a separate exact
enumeration evaluated `N ∈ {5, 6, 7, 8}` and seeds `42`--`46`. For each arm,
all permutations of that arm's eligible records were simulated under the same
Q-day, KMS rate, worker count, IO rate, timing source, exclusion set, and
rotation flag. The oracle therefore varies order only; it is not a
full-scale optimization or a claim about production scheduling.

The table reports the five-seed mean relative gap between the registered
ordering and the best enumerated ordering at `N=8`, together with the mean
rank of the registered ordering among all permutations. Exact-oracle intervals
and all smaller sizes are in `m2_exact_oracle_summary.csv`.

| Arm | Relative E_w gap to exact oracle | Registered-order rank |
|---|---:|---:|
| A0 FIFO | 0.5499080089274997 | 25785.6 / 40320 |
| A1 tiered | 0.12239076002950293 | 535.2 / 40320 |
| A2 expiry exclusion | 0.0661511248672524 | 2.4 |
| A3 adaptive + rotation | 0.04230782859018381 | 2.4 |
| B1 EDF | 0.6820712347213407 | 40320 / 40320 |
| C1 continuous retention | 0 | 1 / 40320 |

C1 reached the enumerated oracle in all 20 C1 runs across the four sizes and
five seeds. This supports the analytical interpretation of C1 under the
small-N simulator conditions, while the nonzero gaps for A1 and A3 show that
their practical policy rules are not exact optimizers even on these small
instances. The result does not establish a global optimum for the full-scale
M2 workload.

### A.5 KMS-QPS by IO-rate two-factor sensitivity

The separate IO sensitivity held KMS capacity fixed, while the earlier
bottleneck experiment did not vary both resources jointly. We therefore ran a
factorial sensitivity over KMS `50`, `200`, and `1000` QPS and assumed IO
rates `1`, `5`, `50`, and `500` MB/s, using the same 30 seeds, Q-day `2033`,
and one worker. The table reports the 30-seed mean difference
`A3 E_w - A2 E_w` in modeled exposure-days; negative values favor A3.

| KMS QPS \ IO (MB/s) | 1 | 5 | 50 | 500 |
|---:|---:|---:|---:|---:|
| 50 | -4.000690845344651e-05 | -6.276619248685216e-05 | -6.788703139438387e-05 | -6.83991152851328e-05 |
| 200 | 1.116782426040888e-05 | -1.159145977301208e-05 | -1.67122986805295e-05 | -1.7224382571280194e-05 |
| 1000 | 2.481441965077436e-05 | 2.0551356173553176e-06 | -3.0657032901646835e-06 | -3.577787180916672e-06 |

The interaction is substantive rather than a formatting artifact. At `50`
QPS, A3 is below A2 at all four IO rates; at `200` QPS it is below A2 from
`5` MB/s upward; and at `1000` QPS it is below A2 only from `50` MB/s
upward. A1, A2, and C1 retain the same relative ordering in all 12 cells.
Both QPS and IO are assumed model parameters, not vendor measurements; the
full arm-by-cell means and intervals are in
`m2_qps_io_sensitivity_summary.csv`.

### A.6 Worker-parallelism sensitivity

The primary M2 configuration uses one worker, so a separate 30-seed run
compared one and four workers at Q-day `2033`, KMS `200` QPS, and the assumed
IO rate of `5` MB/s. The table reports mean `E_w` in exposure-days.

| Workers | A0 FIFO | A1 tiered | A2 expiry exclusion | A3 adaptive + rotation | C1 continuous |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.0005994410126541649 | 0.000331854372659717 | 0.00010298410425988334 | 9.139264448687126e-05 | 0.000245880038056895 |
| 4 | 0.0005785956397840956 | 0.00032031610290113104 | 9.940509657183609e-05 | 8.23578856679527e-05 | 0.00023733209695263308 |

The exposure ranking is unchanged: A3 < A2 < C1 < A1 < A0. Increasing
workers reduced the mean `E_w` by `3.48%`--`9.89%` across the arms, with the
largest modeled reduction for A3. At four workers, KMS utilization reached
`99.99963965131698%` for A0/A1/C1, `99.99848781387654%` for A2, and
`99.92433030514012%` for A3, while
A3 IO utilization rose from `13.406519240576317%` to
`15.67370728628818%`. Thus additional workers move the model toward a KMS
bottleneck rather than providing an unqualified linear speedup. Worker count
is an assumed simulator parameter; the full intervals are in
`m2_worker_sensitivity_summary.csv`.

### A.7 Workload-scale sensitivity and A3 implementation check

To test whether the policy conclusions were tied to the primary `N=10000`
workload, we repeated the M2 simulation at `N=1000`, `10000`, and `100000`
with seeds `42`--`46`, Q-day `2033`, KMS `200` QPS, one worker, and the
assumed IO rate of `5` MB/s. The table reports mean `E_w` in exposure-days.

| N | A0 FIFO | A1 tiered | A2 expiry exclusion | A3 adaptive + rotation | C1 continuous |
|---:|---:|---:|---:|---:|---:|
| 1000 | 5.9717972780503066e-05 | 3.3059423524706906e-05 | 1.0334309940430806e-05 | 9.243502878009594e-06 | 2.4611670753536242e-05 |
| 10000 | 0.0005995880047237432 | 0.0003312187126188771 | 0.00010291275535068542 | 9.153272493178611e-05 | 0.00024521613867720305 |
| 100000 | 0.005991047360103935 | 0.0033177803293057222 | 0.0010307698380220534 | 0.000913351478002144 | 0.002458241238145674 |

The policy ranking is unchanged at all three scales: A3 < A2 < C1 < A1 <
A0. From `N=1000` to `10000`, mean `E_w` increased by `9.902385074119854`
to `10.040327506219347` times across the five arms; from `N=10000` to
`100000`, the corresponding range was `9.978414590877858` to
`10.024793846793449` times. The A3 reduction relative to A2 was
`10.555199802491508%`, `11.057939688934308%`, and `11.39132672383103%` at
the three scales, respectively. These results support scale robustness of
the exposure ordering under this workload model, not a production capacity
forecast.

The scale runner used an O(`N log N`) implementation of the registered A3
priority rule for the larger workloads. A regression comparison against the
original adaptive selector matched all record IDs for `N=1000` and seeds
`42`--`46`; the equivalence evidence is in
`m2_scale_a3_equivalence.csv`. At `N=100000`, mean selection wall time ranged
from `41.30876` ms for A0 to `487.6791` ms for A3 on this host. These wall
times are implementation-cost indicators for one Windows host, not service
throughput or a KMS benchmark. The full runs and five-seed intervals are in
`m2_scale_sensitivity_runs.csv` and `m2_scale_sensitivity_summary.csv`.

### A.8 Independent workload-model sensitivity

Seed replication alone does not test whether the conclusions depend on one
retention and payload generator. We therefore held `N=10000`, Q-day `2033`,
KMS `200` QPS, one worker, and assumed IO `5` MB/s fixed while varying five
synthetic workload profiles over the same 30 seeds (`42`--`71`): the default
reference, short-retention-heavy, long-retention-heavy, payload-heavy, and
recent-record profiles. These are assumed scenarios, not fitted insurer data.

| Workload profile | A2 `E_w` | A3 `E_w` | C1 `E_w` | A3 vs A2 | `E_w` ranking |
|---|---:|---:|---:|---:|---|
| Default reference | 0.00010298410425988334 | 9.139264448687126e-05 | 0.000245880038056895 | 11.255581486401726% lower | A3 < A2 < C1 < A1 < A0 |
| Short-retention-heavy | 1.5908979721133452e-05 | 1.506462424955569e-05 | 0.00028601640918540083 | 5.307414343209716% lower | A3 < A2 < C1 < A1 < A0 |
| Long-retention-heavy | 0.00039009916244956225 | 0.0003341557106719554 | 0.0003505405084125785 | 14.340828477128564% lower | A3 < C1 < A2 < A1 < A0 |
| Payload-heavy | 0.00010297414799374712 | 0.00012674828822045617 | 0.0002459456326867995 | 23.0874842762988% higher | A2 < A3 < C1 < A1 < A0 |
| Recent records | 0.00021172301504332892 | 0.00022640103429221397 | 0.00033062468634826296 | 6.93265172228972% higher | A2 < A3 < C1 < A1 < A0 |

The results qualify, rather than universally strengthen, the A3 claim. A3
remained the lowest-exposure arm in the default, short-retention-heavy, and
long-retention-heavy profiles, but A2 was lower under payload-heavy and
recent-record profiles. In the payload-heavy profile, A3 IO utilization
reached `42.56055991741079%`, compared with `13.406519240576317%` in the
default profile. Thus the workload-family experiment supports a conditional
policy rule: A3 is attractive when its payload-rotation benefit outweighs its
storage cost, whereas A2 is safer when payload IO dominates. The complete
30-seed runs, intervals, and profile definitions are in
`m2_workload_sensitivity_runs.csv`, `m2_workload_sensitivity_summary.csv`, and
`m2_workload_sensitivity_summary.json`.

### A.9 Independent Ubuntu M2 runtime replication

The complete M2 pipeline was rerun in the Ubuntu 24.04.5 LTS VM at commit
`ec4d2a1`, including the calibrated sweep, five- and 30-seed repeats,
continuous-retention baseline, IO and KMS-QPS × IO sensitivity, worker
parallelism, workload scale, independent workload profiles, and the exact
small-N oracle. The run manifest contains 12 `dirty: false` entries under
`m2_linux/run_manifest.json`; all synthetic inputs used the same committed M1
timing artifact and no key material or real insurance data.

For the representative scenario (`q_day=2033`, `KMS=200` QPS, one worker),
the Linux runtime produced the same primary exposure values and ordering as
the Windows artifact:

| Arm | Linux `E_w` |
|---|---:|
| A0 FIFO | 0.0006004297386171089 |
| A1 tiered | 0.00033254727153875783 |
| A2 expiry exclusion | 0.00010280097097741967 |
| A3 adaptive rotation | 9.023420284773591e-05 |
| B1 EDF | 0.000953722683217371 |

Across 26 paired deterministic CSV outputs, 24 were byte-identical. The two
scale CSVs differed only in `selection_wall_ms` and `simulation_wall_ms`,
which are host-specific implementation-time measurements; the exposure,
resource, robustness, workload, and exact-oracle values were not pooled across
hosts. The replication therefore strengthens runtime reproducibility, but it
is not an independent physical-hardware replication because the VM ran on the
same Windows machine.

## Appendix B. Artifact provenance

All experimental numerical values in this draft are copied from the following
committed artifacts:

- M0 environment: `env_notes.md`, `m0_smoke.json`;
- M1: `size_table.csv`, `microbench.csv`;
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
  `fig_exposure.svg`;
- M3: `gas_table.csv`, `shred_verification.json`;
- hypothesis decisions: `hypotheses.json`;
- execution provenance: `run_manifest.json`;
- real-cloud AWS `ap-northeast-2` benchmark: `aws_kms_latency.csv`,
  `aws_kms_raw.jsonl`, `aws_s3_migration.csv`, `aws_s3_raw.jsonl`,
  `aws_bench_manifest.json`, `SHA256SUMS_aws`;
- integrated off-chain (AWS KMS/S3) and on-chain (Anvil) E2E benchmark:
  `crypto/aws_anvil_e2e.py`, `aws_anvil_e2e_raw.jsonl`,
  `aws_anvil_e2e_summary.csv`, `aws_anvil_e2e_manifest.json`,
  `SHA256SUMS_e2e`;
- restatement of Smith's WSPT rule and its enumeration check:
  `paper/THEOREM_WSPT_OPTIMALITY.md`, `tests/test_wspt_theorem.py`.

## CRediT authorship contribution statement

**Jongjae Lee:** Conceptualization, Methodology, Software, Validation, Formal
analysis, Investigation, Data curation, Writing -- original draft, Writing --
review & editing, Visualization.

## Declaration of competing interest

The author declares no known competing financial interests or personal
relationships that could have appeared to influence the work reported in this
paper.

## Declaration of generative AI and AI-assisted technologies in the writing process

During the preparation of this work the author used Claude Code (Anthropic)
in order to organize reproducibility scripts, format tables, and polish English
phrasing. After using this tool, the author reviewed and
verified all numerical artifacts, derivations, and manuscript text and takes full
responsibility for the content of the published article.

## Funding

This research did not receive any specific grant from funding agencies in the
public, commercial, or not-for-profit sectors.

## Data availability

All synthetic-ledger generators, scheduler code, AWS KMS/S3 benchmark
scripts, raw measurement logs, SHA-256 checksum manifests, and the WSPT
check are publicly available at
https://github.com/leeyonsei78/open_insurance_pqc_hndl (`paper/artifacts/`).
No real customer or insurer data were used.

## References

[1] National Institute of Standards and Technology, *Module-Lattice-Based
Key-Encapsulation Mechanism Standard*, FIPS 203, 2024,
https://doi.org/10.6028/NIST.FIPS.203.

[2] D. Moody, R. Perlner, A. Regenscheid, A. Robinson, and D. Cooper,
*Transition to Post-Quantum Cryptography Standards*, NIST IR 8547 (Final),
2026, https://doi.org/10.6028/NIST.IR.8547,
https://csrc.nist.gov/pubs/ir/8547/final.

[3] G. Alagic, E. Barker, L. Chen, D. Moody, A. Robinson, H. Silberg, and
N. Waller, *Recommendations for Key-Encapsulation Mechanisms*, NIST SP
800-227, 2025, https://doi.org/10.6028/NIST.SP.800-227.

[4] M. Dworkin, *Recommendation for Block Cipher Modes of Operation:
Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, 2007,
https://doi.org/10.6028/NIST.SP.800-38D.

[5] D. Connolly, P. Schwabe, and B. E. Westerbaan, *X-Wing: general-purpose
hybrid post-quantum KEM*, Internet-Draft draft-connolly-cfrg-xwing-kem-11,
2026, https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/.

[6] Amazon Web Services, *Using hybrid post-quantum TLS with AWS KMS*, AWS
KMS Developer Guide, accessed 2026-12-05,
https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html.

[7] Amazon Web Services, *AWS KMS cryptography essentials* and *Post-quantum
keys in AWS KMS*, AWS KMS Developer Guide, accessed 2026-12-05,
https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html;
https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html.

[8] M. Mosca, “Cybersecurity in an Era with Quantum Computers: Will We Be
Ready?”, *IEEE Security & Privacy*, 16(5), 38–41, 2018,
https://doi.org/10.1109/MSP.2018.3761723.

[9] S. Baradziej, “Harvest Now, Decrypt Later as a Cross-sector Threat: A
Scoping Review of Data-confidentiality Lifetimes Against Post-quantum
Migration Readiness”, *International Journal of Computational Intelligence
Systems*, 2026, https://doi.org/10.1007/s44196-026-01526-2.

[10] J. Blanco-Romero, F. Almenares Mendoza, C. García Rubio, C. Campo, and
D. Díaz Sánchez, “On the Practical Feasibility of Harvest-Now, Decrypt-Later
Attacks”, arXiv:2603.01091, 2026,
https://arxiv.org/abs/2603.01091.

[11] R. R. Lingala, K. Gangadhara Rao, P. Srujan, S. Manocha, and V. Venkat,
“Benchmarking Post-Quantum Key Encapsulation in S3-Compatible Object Storage
under Client Concurrency”, arXiv:2610.21457, 2026,
https://arxiv.org/abs/2610.21457.

[12] H. H. Razzaq, “Post-Quantum Lattice-Based Cryptographic Schemes for
Long-Term Data-at-Rest Protection in Enterprise Database Systems”, *STAP
Journal of Security Risk Management*, 2026,
https://doi.org/10.63180/jsrm.thestap.2026.1.9.

[13] J. Naranjo Cordero, S. M. Martinez Monterrubio, and G. Torralba Elipe,
“Security policies in quantum computing: a systematic review”, *Discover
Computing*, 2026, https://doi.org/10.1007/s10791-026-10596-x.

[14] BIS Innovation Hub Eurosystem Centre, Banca d'Italia, Banque de France,
Deutsche Bundesbank, Nexi-Colt, and Swift, *Project Leap phase 2:
quantum-proofing payment systems*, Bank for International Settlements, 2025,
https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems.

[15] D. Boneh and R. J. Lipton, “A Revocable Backup System”, in *Proceedings
of the 6th USENIX Security Symposium*, 1996,
https://www.usenix.org/conference/6th-usenix-security-symposium/revocable-backup-system.

[16] A. S. Pavliv, “Blockchain-Based Anonymization Methods with Smart Contract
for Data Expiry: Toward GDPR-Compliant Lifecycle Management”, *Academic
Journals and Conferences*, 10(2), 173–177, 2025,
https://doi.org/10.23939/acps2025.02.173.

[17] P. Jayaraman and R. Delhibabu, “TeleZK-L2: a scalable zk-SNARK
framework for privacy-preserving telehealth data verification on Layer-2
blockchain”, *Frontiers in Blockchain*, 2026,
https://doi.org/10.3389/fbloc.2026.1762781.

[18] P. Ghaly, H. Gjermundrød, and I. Dionysiou, “Privacy-Preserving ‘Right
to Be Forgotten’ in Configurable Blockchain Tokenization: A Cryptographic
Audit Framework”, *2025 IEEE International Conference on Blockchain and
Distributed Systems*, 2025,
https://doi.org/10.1109/BRAINS67003.2025.11302955.

[19] European Data Protection Board, *Guidelines 02/2025 on processing of
personal data through blockchain technologies*, Version 2.0, 2026,
https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en.

[20] European Parliament and Council, *Regulation (EU) 2016/679 (General Data
Protection Regulation)*, Article 17, 2016,
https://eur-lex.europa.eu/eli/reg/2016/679/oj.

[21] Republic of Korea, *Personal Information Protection Act*, Article 21,
current public-law text accessed 2026-12-05,
https://www.law.go.kr/법령/개인정보보호법.

[22] Financial Consumer Protection Act Enforcement Decree, Article 26,
Republic of Korea, current public-law text accessed 2026-12-05,
https://www.law.go.kr/LSW/lsLinkCommonInfo.do?lspttninfSeq=166901.

[23] Credit Information Use and Protection Act, Article 20-2, Republic of
Korea, current public-law text accessed 2026-12-05,
https://law.go.kr/lsLinkCommonInfo.do?lsJoLnkSeq=1020414797.

[24] Republic of Korea, *Commercial Act*, Article 33, current public-law text
accessed 2026-12-05,
https://www.law.go.kr/lsLinkProc.do?joNo=003300&lsClsCd=L&lsNm=%EC%83%81%EB%B2%95&mode=11.

[25] 금융보안원, “금융권 양자컴퓨팅 활용 및 보안 관련 연구보고서 2종
배포”, press release, 2025-07-30,
https://www.fsec.or.kr/bbs/detail?bbsNo=11751&menuNo=69.

[26] 임준수, *금융권의 양자내성암호 전환 과제*, KIRI Global Issues,
Korea Insurance Research Institute, 2026-11-09,
https://kiri.or.kr/report/downloadFile.do?docId=899089.

[27] T. Dominguez Anguiano and L. Parte, “The state of art, opportunities and
challenges of blockchain in the insurance industry: a systematic literature
review”, *Management Review Quarterly*, 2023,
https://doi.org/10.1007/s11301-023-00328-6.

[28] Y. Chen, C. Zhao, and Y. Gao, “Blockchain applications in health
insurance: a review of applications, challenges, and prospects”, *Frontiers
in Blockchain*, 2025, https://doi.org/10.3389/fbloc.2025.1699290.

[29] W. E. Smith, “Various optimizers for single-stage production”, *Naval
Research Logistics Quarterly*, 3(1–2), 59–66, 1956,
https://doi.org/10.1002/nav.3800030106.

[30] M. R. Garey, D. S. Johnson, and R. Sethi, “The complexity of flowshop
and jobshop scheduling”, *Mathematics of Operations Research*, 1(2),
117–129, 1976, https://doi.org/10.1287/moor.1.2.117.

[31] M. L. Pinedo, *Scheduling: Theory, Algorithms, and Systems*, 5th ed.,
Springer, Cham, 2016, https://doi.org/10.1007/978-3-319-26580-3.

[32] A. Everspaugh, K. G. Paterson, T. Ristenpart, and S. Scott, “Key
Rotation for Authenticated Encryption”, in *Advances in Cryptology – CRYPTO
2017, Part III*, LNCS 10403, Springer, 98–129, 2017,
https://doi.org/10.1007/978-3-319-63697-9_4.

[33] A. Lehmann and B. Tackmann, “Updatable Encryption with Post-Compromise
Security”, in *Advances in Cryptology – EUROCRYPT 2018*, LNCS, Springer,
2018, https://doi.org/10.1007/978-3-319-78372-7_22.

[34] D. Joseph, R. Misoczki, M. Manzano, J. Tricot, F. Dominguez Pinuaga,
O. Lacombe, S. Leichenauer, J. Hidary, P. Venables, and R. Hansen,
“Transitioning organizations to post-quantum cryptography”, *Nature*,
605(7909), 237–243, 2022, https://doi.org/10.1038/s41586-022-04623-2.

[35] D. Ott, K. Paterson, and D. Moreau, “Where Is the Research on
Cryptographic Transition and Agility?”, *Communications of the ACM*, 66(4),
29–32, 2023, https://doi.org/10.1145/3567825.

[36] E. Barker, L. Chen, D. Cooper, D. Moody, A. Regenscheid, M. Souppaya,
W. Newhouse, R. Housley, S. Turner, W. Barker, and K. Kent, *Considerations
for Achieving Cryptographic Agility: Strategies and Practices*, NIST CSWP 39,
2025, https://doi.org/10.6028/NIST.CSWP.39.

[37] J. Reardon, D. Basin, and S. Capkun, “SoK: Secure Data Deletion”, in
*Proceedings of the 2013 IEEE Symposium on Security and Privacy*, 301–315,
2013, https://doi.org/10.1109/SP.2013.28.

[38] N. Bindel, J. Brendel, M. Fischlin, B. Goncalves, and D. Stebila,
“Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange”, in
*Post-Quantum Cryptography – PQCrypto 2019*, LNCS 11505, Springer, 2019,
https://doi.org/10.1007/978-3-030-25510-7_12.

The standards references define the cryptographic components and migration
context; they do not validate this repository's measured performance or
policy assumptions. [11] and [12] are respectively an arXiv performance
preprint and an analytical model; [5] is an individual Internet-Draft, not an
RFC. No external legal clause, Q-day prediction, or production gas claim is
introduced here.
