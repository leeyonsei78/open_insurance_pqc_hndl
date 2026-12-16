# Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against Harvest-Now-Decrypt-Later Threats

**Author:** Jongjae Lee (Independent Researcher, Seoul, Republic of Korea; `privat@naver.com`; ORCID: `https://orcid.org/0009-0001-2693-1482`)

## Highlights

- DEK-only ML-KEM-768 re-wrapping narrows future HNDL exposure without re-encryption.
- AWS S3 DEK-only re-wrapping stays flat from 4 KiB to 4 MiB, 1.78x-1.91x faster.
- One AWS KMS ReEncrypt call halves KMS latency versus two calls (124.6 vs 244.5 ms).
- By Smith's WSPT rule, migration order is optimal when one stage is the bottleneck.
- Anvil EVM registry audits migration and shredding at stable gas cost.

## Abstract

Long-retention insurance records face a harvest-now-decrypt-later (HNDL)
threat: ciphertexts and wrapped data-encryption keys (DEKs) copied today may
be decrypted after a post-quantum transition. This study designs and
evaluates a policy-aware migration architecture that re-wraps DEKs using
NIST FIPS 203 ML-KEM-768 (and hybrid X25519+ML-KEM-768) without
re-encrypting payloads, prioritizes records by retention risk, and records
tamper-evident migration and crypto-shredding commitments on an EVM registry.

On the benchmark host, native ML-KEM-768 re-wrapping (Python `cryptography`
library) took a calibrated median of 130.75 µs with a 1148-byte wrapped DEK;
the hybrid X25519+ML-KEM-768 wrapped DEK was 1180 bytes. Across five
synthetic seeds (Q-day 2033, KMS limit 200 QPS, one worker),
retention-weighted exposure fell from 6.00 × 10⁻⁴ days under
first-in-first-out (FIFO) order to 3.31 × 10⁻⁴ under retention tiers, 1.03 × 10⁻⁴
with expiry exclusion, and 9.15 × 10⁻⁵ with adaptive payload rotation,
whereas earliest-expiry-first ordering (9.54 × 10⁻⁴ days) increased exposure
relative to FIFO; a 30-seed robustness run preserved this ordering. Local Anvil gas remained stable (72,882 for register, 52,120 for
migrate and 31,634 for shred).

To check these bottlenecks on a real cloud, we benchmarked AWS KMS and S3
in the Seoul region (ap-northeast-2) using temporary resources that were
deleted afterwards. A single KMS ReEncrypt call (124.61 ms median) halved round-trip latency
compared with Decrypt plus GenerateDataKey (244.52 ms), and DEK-only S3
re-wrapping latency stayed roughly flat from 4 KiB to 4 MiB. An integrated 10-record run over AWS KMS/S3 and a local EVM registry took
544.19 ms per migration, of which 96.18% was off-chain, 0.01% commitment
derivation and 3.78% on-chain, at a mean of 52,112.8 gas. By Smith's classical rule, risk-weighted shortest-processing-time (WSPT)
ordering is optimal when a single migration stage is the bottleneck. Together, the results quantify how far future HNDL exposure can be
narrowed, without claiming retroactive protection or proof that external
copies were deleted.

**Keywords:** HNDL, envelope encryption, DEK re-wrapping, ML-KEM-768,
X25519, synthetic insurance ledger, crypto-shredding, Anvil

## 1. Introduction

Long-retention insurance records are attractive targets for HNDL
adversaries because the data remain valuable for years after a copy is
taken. This study asks a narrower question than how to make all historical
data safe: how quickly can a migration close the window in which new copies
are still harvested under a legacy wrapping scheme?

The system under study uses AES-256-GCM for payload encryption. A random DEK
encrypts the payload, and an asymmetric or KEM-based key-encryption
mechanism wraps that DEK. A migration can therefore take one of two forms:

1. **DEK-only re-wrapping:** unwrap the existing DEK and wrap the same DEK
   under a new scheme. The payload ciphertext is preserved.
2. **DEK rotation:** create a new DEK, encrypt the payload again, and wrap the
   new DEK. This is retained as a storage-rewrite control arm.

The distinction matters for HNDL interpretation. Re-wrapping does not recall
or decrypt copies that were harvested before the migration. It only closes
the window for later harvests. Accordingly, this paper reports completion
times and exposure-window areas rather than claiming that re-wrapping
retroactively removes risk.

This work makes five contributions, each with stated limits:

- a five-suite M1 envelope microbenchmark covering RSA-OAEP, native and
  pure-Python ML-KEM-768, and the local hybrid construction;
- a deterministic M2 synthetic-ledger scheduler comparing FIFO, EDF,
  retention ordering, expiry exclusion, and adaptive rotation, repeated over
  multiple seeds, with a residual-confidentiality sensitivity analysis and a
  continuous retention-priority baseline;
- an M3 local Anvil registry that stores salted/HMAC-style ciphertext
  commitments rather than plaintext or keys and records migration and
  shredding transitions;
- committed artifacts and manifests that distinguish measured values,
  scheduler parameters, policy assumptions, and limitations;
- validation on live AWS KMS and AWS S3 services (`ap-northeast-2`), an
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

The five pre-registered M2 arms are:

- **A0:** FIFO over the deterministic shuffled synthetic ledger;
- **A1:** P30, then P10, then P5, with earliest expiry first within a class;
- **A2:** A1 after excluding records whose expiry year is on or before the
  selected Q-day;
- **A3:** the A2 eligible set, ordered adaptively by retention risk per
  rewritten byte, with DEK rotation and payload rewriting;
- **B1:** earliest-expiry-first (EDF) over all records, included as an
  ordering baseline that does not use retention classes or expiry exclusion.

A sixth arm, C1, orders every eligible record by descending continuous
remaining retention, without expiry exclusion or payload rotation. It was
added after registration as a continuous-risk comparator (Section 3.1) and is
not part of the pre-registered hypotheses.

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
metrics, an EDF and policy-aware comparison, a measured re-wrap calibration,
and a crypto-shredding audit experiment with its evidence boundary. This
paper does not claim a new KEM, a new hybrid standard, a legal interpretation
of retention, or a proof of universal deletion. The hybrid combination is
treated as a local research construction, not as a standardized protocol.

Table 1 positions the study against the closest verified sources. The
comparison is by problem scope and evidence type; it is not a claim that the
external studies used the same hardware, ledger, cryptographic suite, or
metrics.

**Table 1.** Positioning of this study against the closest related sources.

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

The M0 artifacts report Windows 11, CPython 3.13.3, `cryptography
51.0.1`, and 31.838 GiB of RAM on a host with 12 logical CPUs. Foundry
`forge` and `anvil` were both version 1.10.1. Native ML-KEM-768 was available and passed an encapsulation–decapsulation round-trip test. The `kyber-py` fallback was version
1.2.0 and also passed its round trip. AES-256-GCM and X25519 round trips
passed.

The M1 run used native and pure-Python ML-KEM where available. The M2
scheduler used the measured native ML-KEM p50 values of 39.0 microseconds
for wrap and 55.05 microseconds for unwrap, the independent calibration
p50 of 130.75 microseconds for one re-wrap service interval, and the
measured native wrapped-DEK size of 1148 bytes. The calibration measured
the actual `rewrap` call separately; it is not the sum of the wrap and
unwrap rows. The M2 IO rate of 5000000 bytes per second is explicitly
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

The M1 benchmark used N = 1000 observations and 50 warm-up iterations per
operation. The calibrated M2 sweep used N = 10000 and seed 42, with KMS
levels 50, 200, and 1000 QPS, worker levels 1 and 4, and Q-day
scenarios 2030, 2033, 2035, and 2040. The repeat experiment used
seeds 42, 43, 44, 45, and 46 at Q-day 2033, KMS 200 QPS, and
one worker. Continuous metrics use a 95% normal-approximation interval over
seeds; exclusion rates use a pooled Wilson 95% interval over synthetic
records. A separate robustness run used seeds 42–71 with the same
parameters and was not used to change the pre-registered five-seed decision
criteria. Paired effects use within-seed differences and the same normal
approximation. A separate C1 baseline orders every eligible record by
descending continuous remaining retention, without expiry exclusion or
payload rotation. The assumed IO rate was varied over 1, 5, 50, and
500 MB/s in a separate 30-seed sensitivity run; these are model scenarios,
not storage measurements. A separate local storage calibration used the
synthetic native ML-KEM envelope sizes, 1000 observations, 50 warm-ups,
and `fsync` on a Windows temporary filesystem; it was not substituted into
the M2 model because it is not an end-to-end storage benchmark. M3 used a
local Anvil chain with chain ID 31337 and record levels 1, 100, and
1000. Worker parallelism was separately varied between 1 and 4 at the
default QPS and IO parameters.

### 3.2 M1 envelope benchmark

The payload used for the size table was 4104 bytes. In Table 2, latencies are in microseconds and are copied from `microbench.csv`; the size columns are
copied from `size_table.csv`.

**Table 2.** M1 envelope microbenchmark: re-wrap latency (µs) and envelope sizes (bytes).

| Suite | Backend | Re-wrap p50 | Re-wrap p95 | Wrapped DEK bytes | Total envelope bytes |
|---|---:|---:|---:|---:|---:|
| RSA-2048-OAEP | native | 546.35 | 1049.08 | 256 | 4388 |
| RSA-3072-OAEP | native | 1708.95 | 3134.85 | 384 | 4516 |
| ML-KEM-768 | native | 92.8 | 167.11 | 1148 | 5280 |
| ML-KEM-768 | python | 9143.65 | 14435.595 | 1148 | 5280 |
| Hybrid X25519+ML-KEM-768 | native | 198.9 | 379.625 | 1180 | 5312 |

For additional context, the native ML-KEM wrap p50/p95 were 39.0 and
83.30 microseconds, and its unwrap p50/p95 were 55.05 and
90.3 microseconds. The hybrid wrap p50/p95 were 101.4 and
205.07 microseconds, and its unwrap p50/p95 were 85.9 and
136.67 microseconds.

The native and pure-Python latency paths are not treated as a scientific
performance comparison: they are different implementations and are reported
as separate backends. The byte comparison is meaningful within the recorded
storage formats. Native ML-KEM used a 64-byte raw private seed in the size
table, while the `kyber-py` path used a 2400-byte expanded decapsulation
key. The native ML-KEM public key was 1184 bytes; the hybrid public key was
1216 bytes.

### 3.3 M2 scheduler

The scheduler models two KMS operations per eligible DEK migration, the
independently calibrated native re-wrap service, a shared KMS rate, worker
availability, and a shared IO resource. The result is a deterministic
discrete-event **simulation**, not a second run of cryptographic operations
over 10000 real keys. The artifact therefore reports measured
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

The registry is compiled with Solidity 0.8.24 and tested with Foundry.
The Anvil runner deployed the registry locally and submitted register,
recordMigration, and shredPolicy transactions. It measured gas from local
receipts for n = 1, 100, and 1000. It also tested expiry rejection,
legal-hold rejection, commitment verification after shredding, and
controlled off-chain decryption failure after discarding the DEK reference.

A separate integrated runner (`crypto/aws_anvil_e2e.py`) migrated 10
synthetic 256 KiB records with the AWS S3/KMS path of Section 4.6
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
`tests/test_wspt_theorem.py` against exhaustive enumeration of 7! orders
for 25 random instances of the single-stage model (zero gap). This check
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

### 4.1 M1 envelope cost and re-wrapping

The measured native ML-KEM re-wrap p50 was 92.8 microseconds, compared with
546.35 for RSA-2048-OAEP and 1708.95 for RSA-3072-OAEP. The
hybrid re-wrap p50 was 198.9 microseconds. The hybrid wrapped DEK was
1180 bytes, compared with 384 bytes for RSA-3072-OAEP; its total envelope
was 5312 bytes, compared with 4516 bytes for RSA-3072-OAEP.

The independent calibration artifact measured a native ML-KEM re-wrap p50 of
130.75 microseconds, a p95 of 265.42 microseconds, and a
mean of 153.67 microseconds. Its ratio to the M1 re-wrap p50 was
1.409. We use the calibration p50 for scheduler CPU service
because it measures the same re-wrap call as the modeled migration operation;
the original M1 row remains the five-suite microbenchmark result.

The M1 measurements support the storage distinction used in M2: changing
the wrapping representation changes the wrapped-DEK component while leaving
the 4132-byte AES-GCM payload ciphertext component in the size table. The
payload ciphertext component is therefore not rewritten in the DEK-only
arms.

### 4.2 Exposure-window results

Table 3 reports the five-seed mean and 95% interval from
`m2_repeat_summary.csv` at Q-day 2033, KMS 200 QPS, and one worker.
Continuous-metric intervals are normal-approximation intervals over the five
independent synthetic seeds; the exclusion-rate interval is the pooled Wilson
interval.

**Table 3.** Five-seed exposure results at Q-day 2033, KMS 200 QPS and one worker.

| Arm | Mean E_u | Mean E_w | E_w 95% interval | p95 completion mean | Makespan mean | Exclusion rate |
|---|---:|---:|---:|---:|---:|---:|
| A0 FIFO | 5.996 | 5.996 × 10⁻⁴ | (5.970–6.022) × 10⁻⁴ | 1.139 × 10⁻³ | 1.199 × 10⁻³ | 0 |
| A1 tiered | 5.996 | 3.312 × 10⁻⁴ | (3.299–3.326) × 10⁻⁴ | 1.139 × 10⁻³ | 1.199 × 10⁻³ | 0 |
| A2 expiry exclusion | 0.3387 | 1.029 × 10⁻⁴ | (1.025–1.033) × 10⁻⁴ | 2.250 × 10⁻⁴ | 2.849 × 10⁻⁴ | 0.7624 |
| A3 adaptive rotation | 0.3655 | 9.153 × 10⁻⁵ | (9.086–9.221) × 10⁻⁵ | 2.449 × 10⁻⁴ | 3.227 × 10⁻⁴ | 0.7624 |
| B1 EDF | 5.996 | 9.540 × 10⁻⁴ | (9.536–9.545) × 10⁻⁴ | 1.139 × 10⁻³ | 1.199 × 10⁻³ | 0 |

The exclusion-rate Wilson interval for both A2 and A3 was
0.7586–0.7661. A0 serves as a model check: its ratio of E_w to makespan in the calibrated
sweep is 0.5007, close to the value of about one half expected
when the processing order is unrelated to retention. A1 changes
ordering but not total work, so its makespan and unweighted exposure remain
the same in this slice while its retention-weighted exposure decreases. The relative reduction used for H2 is 0.4462.

B1 is an important negative baseline: earliest expiry alone is not equivalent
to the retention-class policy and produced a higher E_w than A0 in this
synthetic ledger. A2 changes the eligible set. In the representative seed
42, its exclusion rate is 0.7634, its KMS operation count is 4732, and
its retention-weighted exposure is 1.028 × 10⁻⁴. The relative reduction from A1 used for H3 is 0.6909. This is a conditional policy result, not a claim that
records expiring before Q-day are universally safe to leave under a legacy
wrapper.

A3 has the same eligible count as A2 but rewrites the payload. In seed 42,
its retention-weighted exposure is 9.023 × 10⁻⁵ days, while its
makespan is 3.201 × 10⁻⁴ days rather than A2's
2.837 × 10⁻⁴ days. The adaptive arm rewrote 18447110 bytes,
including 15730942 payload bytes; A2 rewrote 2716168 bytes and no payload
bytes. This separates a lower exposure metric from a higher storage rewrite
burden.

### 4.3 KMS and storage load

Table 4 lists rows from `m2_bottleneck.csv` for Q-day 2033. A0 and A1
have the same resource load because both migrate all 10000 records.

**Table 4.** Modeled KMS and storage load at Q-day 2033.

| Arm | KMS QPS | Workers | KMS ops | Rewrite bytes | Makespan days | KMS wait p95 ms | KMS util % | CPU util % | IO util % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A0 | 50 | 1 | 20000 | 11480000 | 4.671 × 10⁻³ | 0.0 | 99.11 | 0.3240 | 0.5689 |
| A0 | 200 | 1 | 20000 | 11480000 | 1.199 × 10⁻³ | 0.0 | 96.52 | 1.262 | 2.216 |
| A0 | 1000 | 1 | 20000 | 11480000 | 2.732 × 10⁻⁴ | 0.0 | 84.73 | 5.539 | 9.727 |
| A0 | 50 | 4 | 20000 | 11480000 | 4.630 × 10⁻³ | 119.64 | 99.9999 | 0.08172 | 0.5740 |
| A0 | 200 | 4 | 20000 | 11480000 | 1.157 × 10⁻³ | 29.64 | 99.9996 | 0.3269 | 2.296 |
| A0 | 1000 | 4 | 20000 | 11480000 | 2.315 × 10⁻⁴ | 5.640 | 99.998 | 1.634 | 11.48 |
| A2 | 200 | 1 | 4732 | 2716168 | 2.837 × 10⁻⁴ | 0.0 | 96.52 | 1.262 | 2.216 |
| A3 | 200 | 1 | 4732 | 18447110 | 3.201 × 10⁻⁴ | 0.0 | 85.54 | 1.118 | 13.34 |
| B1 | 200 | 1 | 20000 | 11480000 | 1.199 × 10⁻³ | 0.0 | 96.52 | 1.262 | 2.216 |

The KMS rate remains the dominant modeled resource in the one-worker A0
cases: the KMS utilization entries are 99.11,
96.52, and 84.73 percent for QPS 50, 200,
and 1000, respectively. With four workers, the scheduler exposes modeled
KMS queue waiting, including 119.64 milliseconds at QPS 50.
The A3 IO utilization is 13.34 percent in the selected slice,
higher than A2's 2.216 percent because payload bytes are
rewritten. These are scheduler outputs under the recorded assumed IO rate,
not measurements of a production storage system.

### 4.4 Q-day sensitivity

The Q-day sensitivity file keeps KMS at 200 QPS and workers at 1. A0 and
A1 have no exclusions, so their values remain unchanged across the recorded
Q-day scenarios. A2 and A3 respond to the eligible set (Table 5).

**Table 5.** Q-day sensitivity of A2 and A3 (KMS 200 QPS, one worker).

| Q-day | A2 eligible | A2 excluded | A2 exclusion rate | A2 E_w | A3 E_w |
|---:|---:|---:|---:|---:|---:|
| 2030 | 3599 | 6401 | 0.6401 | 1.412 × 10⁻⁴ | 1.330 × 10⁻⁴ |
| 2033 | 2366 | 7634 | 0.7634 | 1.028 × 10⁻⁴ | 9.023 × 10⁻⁵ |
| 2035 | 1998 | 8002 | 0.8002 | 9.253 × 10⁻⁵ | 7.803 × 10⁻⁵ |
| 2040 | 1910 | 8090 | 0.809 | 8.557 × 10⁻⁵ | 7.398 × 10⁻⁵ |

This sensitivity is not a forecast of Q-day. It shows how the result changes
when the assumed scenario boundary changes. In particular, the policy
benefit of A2 depends on treating records at or before the boundary as
outside the HNDL-loss set.

### 4.5 Repetition, paired effects, and residual-confidentiality sensitivity

The repeat artifacts provide an uncertainty estimate that is absent from a
single deterministic seed. Across seeds 42–46, the A0 E_w interval was
(5.970–6.022) × 10⁻⁴, while A1's was
(3.299–3.326) × 10⁻⁴. A2's interval was
(1.025–1.033) × 10⁻⁴, and A3's was
(9.086–9.221) × 10⁻⁵. The B1 EDF interval was
(9.536–9.545) × 10⁻⁴.

As a broader deterministic robustness check, the same pipeline was run over
30 seeds (42–71). This is not an independent hardware replication and
does not turn the synthetic ledger into population data; it tests whether the
arm ordering is an artifact of the five pre-registered seeds. Table 6 summarizes the results.

**Table 6.** Thirty-seed robustness run (seeds 42–71).

| Arm | 30-seed mean E_w | 95% interval | Exclusion rate | Wilson 95% interval |
|---|---:|---:|---:|---:|
| A0 FIFO | 5.994 × 10⁻⁴ | (5.980–6.009) × 10⁻⁴ | 0 | 0–1.281 × 10⁻⁵ |
| A1 tiered | 3.319 × 10⁻⁴ | (3.314–3.323) × 10⁻⁴ | 0 | 0–1.281 × 10⁻⁵ |
| A2 expiry exclusion | 1.030 × 10⁻⁴ | (1.028–1.031) × 10⁻⁴ | 0.7617 | 0.7602–0.7632 |
| A3 adaptive rotation | 9.139 × 10⁻⁵ | (9.118–9.161) × 10⁻⁵ | 0.7617 | 0.7602–0.7632 |
| B1 EDF | 9.534 × 10⁻⁴ | (9.530–9.537) × 10⁻⁴ | 0 | 0–1.281 × 10⁻⁵ |

The broader run preserves the primary conclusion: A1 remains below A0,
A2 and A3 remain below A1 under the expiry assumption, and B1 remains above
A0 in this synthetic workload. Because all 30 seeds are generated by the
same ledger model on the same host, this is a robustness interval rather than
a claim of external generalizability.

To quantify paired arm differences, the analysis also compares each arm with
the same seed's reference arm. The reported effect is the relative reduction
`(reference - comparison) / reference`; positive values indicate lower
exposure than the reference (Table 7).

**Table 7.** Paired relative E_w reductions over 30 seeds.

| Comparison | Mean relative E_w reduction | Paired 95% interval |
|---|---:|---:|
| A1 versus A0 | 0.4464 | 0.4449–0.4479 |
| A2 versus A1 | 0.6897 | 0.6890–0.6903 |
| A3 versus A1 | 0.7246 | 0.7237–0.7254 |
| B1 versus A0 | −0.5905 | −0.5944 to −0.5865 |

These intervals use normal approximation over paired seed differences. They
describe robustness of this synthetic experiment, not a significance claim
for production insurers or a randomly sampled population.

As a distribution-free sensitivity check, the same paired effects were
resampled 10,000 times with replacement over the 30 seed pairs. For `E_w`,
the percentile-bootstrap intervals were 0.4449–0.4479
for A1 versus A0, 0.6890–0.6903 for A2 versus
A1, 0.7238–0.7254 for A3 versus A1, and
−0.5944 to −0.5867 for B1 versus A0. The C1 versus
A1 interval was 0.2584–0.2598. These intervals
are robustness intervals over deterministic synthetic seed pairs, not
population inference or p-values; they preserve the direction of the
normal-approximation results. The bootstrap seed was 20261205, and the
complete multi-metric artifact is `m2_bootstrap_effects.csv`.

The separate continuous-priority baseline C1 had a 30-seed mean `E_w` of
2.459 × 10⁻⁴ with a 95% interval of
(2.455–2.463) × 10⁻⁴. Relative to A1, its
paired mean reduction was 0.2591, with a 95% interval of
0.2584–0.2598. C1 is not a new
pre-registered hypothesis or a claim of global optimality; it is a stronger
continuous-risk comparator showing that the practical class-tiered A1 policy
leaves room for further scheduling optimization.

The residual-confidentiality sensitivity is reported separately because it
changes the policy interpretation rather than the scheduler's service time.
Table 8 reports it for seed 42, Q-day 2033, KMS 200 QPS and one worker.

**Table 8.** Residual-confidentiality sensitivity for seed 42.

| Residual fraction rho | A2 effective E_w | A3 effective E_w |
|---:|---:|---:|
| 0.0 | 1.028 × 10⁻⁴ | 9.023 × 10⁻⁵ |
| 0.25 | 1.237 × 10⁻⁴ | 1.138 × 10⁻⁴ |
| 0.5 | 1.446 × 10⁻⁴ | 1.374 × 10⁻⁴ |
| 1.0 | 1.864 × 10⁻⁴ | 1.845 × 10⁻⁴ |

At `rho=0`, excluded records contribute zero modeled exposure, matching the
policy assumption. As `rho` increases, the apparent benefit of exclusion
shrinks; at `rho=1`, excluded records retain their full modeled exposure.
This sensitivity prevents the A2 result from being read as a cryptographic
or legal conclusion.

### 4.6 AWS KMS and S3 envelope-migration benchmark (`ap-northeast-2`)

To ground the modeled KMS and storage parameters in operational cloud
infrastructure, we executed `crypto/aws_bench.py` in AWS `ap-northeast-2`
(Seoul) on a clean commit (`dirty=false`, `boto3 1.45.0`,
`botocore 1.45.0`, `cryptography 46.0.3`, recorded in
`paper/artifacts/aws_bench_manifest.json` and verified by `SHA256SUMS_aws`).
Temporary KMS symmetric keys (`SYMMETRIC_DEFAULT`) and a temporary S3
bucket were provisioned for the run and cleaned up immediately afterward
(S3 bucket deleted; KMS keys scheduled for 7-day deletion).

Across 100 measured calls per operation (10 warm-up calls discarded),
AWS KMS API latencies were as shown in Table 9.

**Table 9.** AWS KMS API latency in ap-northeast-2 (N = 100 per operation).

| KMS Operation (`ap-northeast-2`, N=100) | Mean (ms) | Stddev (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | --- | --- | --- | --- | --- |
| `GenerateDataKey` | 122.638 | 26.718 | 119.259 | 124.754 | 128.609 |
| `Encrypt` | 127.904 | 26.344 | 125.192 | 126.128 | 129.000 |
| `Decrypt` | 127.772 | 26.007 | 125.265 | 126.054 | 129.340 |
| `ReEncrypt` | 125.640 | 25.034 | 124.610 | 126.363 | 131.619 |

A single `ReEncrypt` call (124.610 ms median) halves KMS round-trip
latency compared with the `Decrypt` plus `GenerateDataKey` pair (244.524 ms
combined median) that full-payload rotation requires. A KMS `ReEncrypt` call
with standard `SYMMETRIC_DEFAULT` keys takes about 125 ms, roughly three
orders of magnitude longer than local ML-KEM-768 re-wrapping (about 0.13
ms). In this setting, cloud KMS round trips, not post-quantum arithmetic,
dominate migration service time.

Across 4 KiB, 256 KiB, and 4 MiB S3 objects (20 measured trials and
3 warm-up trials per mode/size), we compared `full_payload_rotation`
(`GetObject` + `Decrypt` + `GenerateDataKey` + AES-256-GCM re-encrypt +
`PutObject`), `sidecar_dek_rewrap` (1 KiB `.dek` sidecar `GetObject` +
`ReEncrypt` + `PutObject`), and `metadata_copy_rewrap` (`HeadObject` +
`ReEncrypt` + server-side `CopyObject` with `MetadataDirective='REPLACE'`). Table 10 reports the results.

**Table 10.** AWS S3 envelope-migration latency by payload size and mode.

| Payload Size | Mode | p50 (ms) | Mean (ms) | p95 (ms) | Get/Head p50 (ms) | KMS p50 (ms) | Put/Copy p50 (ms) | Throughput p50 (MiB/s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 4 KiB | `full_payload_rotation` | 642.163 | 642.843 | 650.072 | 140.116 | 238.732 | 263.156 | 0.0061 |
| 4 KiB | `sidecar_dek_rewrap` | 537.868 | 561.295 | 788.729 | 140.549 | 125.677 | 266.954 | 0.0073 |
| 4 KiB | `metadata_copy_rewrap` | 442.881 | 442.900 | 448.883 | 138.169 | 125.466 | 179.279 | 0.0088 |
| 256 KiB | `full_payload_rotation` | 669.450 | 778.719 | 1074.412 | 144.522 | 250.064 | 273.825 | 0.3734 |
| 256 KiB | `sidecar_dek_rewrap` | 535.268 | 548.600 | 558.973 | 141.473 | 126.111 | 267.132 | 0.4671 |
| 256 KiB | `metadata_copy_rewrap` | 454.824 | 468.849 | 502.870 | 139.462 | 127.003 | 187.306 | 0.5497 |
| 4 MiB | `full_payload_rotation` | 937.796 | 957.959 | 1046.635 | 271.730 | 253.126 | 409.675 | 4.265 |
| 4 MiB | `sidecar_dek_rewrap` | 526.236 | 525.085 | 531.667 | 136.412 | 126.485 | 261.206 | 7.601 |
| 4 MiB | `metadata_copy_rewrap` | 489.786 | 506.697 | 536.302 | 131.955 | 127.932 | 228.274 | 8.167 |

Over a 1024-fold payload increase (4 KiB to 4 MiB), both DEK-only
modes stay roughly flat (537.87 to 526.24 ms for the sidecar mode;
442.88 to 489.79 ms for the metadata-copy mode), whereas
`full_payload_rotation` scales with payload transfer (642.16 to 937.80 ms), yielding a
1.78x–1.91x speedup for DEK-only migration at 4 MiB.

### 4.7 Registry gas and shredding verification

Table 11 reports the Anvil gas per registry operation.

**Table 11.** Anvil gas per registry operation.

| n | Register first | Register steady | recordMigration | shredPolicy |
|---:|---:|---:|---:|---:|
| 1 | 72882 | 72882 | 52120 | 31634 |
| 100 | 72882 | 72870 | 52108 | 31622 |
| 1000 | 72882 | 72882 | 52108 | 31634 |

The artifact-derived register spread is 1.647 × 10⁻⁴, and the
maximum shred gas is 31634 versus a minimum register gas of 72870.
These results meet the pre-registered H4 criterion in
`hypotheses.json` for this local implementation and measurement procedure.

The shred verification recorded:

- state before shredding: 2 (`MIGRATED`);
- state after shredding: 3 (the terminal shredded state);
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
AWS KMS/S3 round trips, and local EVM gas. To test whether they
compose, `crypto/aws_anvil_e2e.py` migrated 10 synthetic 256 KiB
insurance records end to end in real AWS `ap-northeast-2` while committing
each migration to an `EncryptedPolicyRegistry` deployed on a local Foundry
Anvil chain (chain ID 31337, Solidity 0.8.24, optimizer runs 200). The run used the clean commit `a8ee929` (`dirty=false`, no uncommitted
changes), and its artifacts are verified by `SHA256SUMS_e2e`. All temporary resources were
removed immediately afterward: 24 S3 objects and the run bucket were
deleted (a subsequent HeadBucket request fails), and both temporary KMS keys are
`PendingDeletion` with a 7-day window, recorded in
`aws_anvil_e2e_manifest.json`.

Each record is registered on chain first (`register` with an off-chain
HMAC-SHA256 ciphertext commitment whose salt never leaves the host) and then
migrated inside a single timed window: S3 `GetObject` of the 1 KiB `.dek`
sidecar envelope, AWS KMS `ReEncrypt` from the source key to the target key,
S3 `PutObject` of the re-wrapped sidecar, HMAC-SHA256(salt, envelope)
commitment derivation, and a signed `recordMigration` transaction submitted
over JSON-RPC (`cast mktx` for build and sign, `eth_sendRawTransaction` for
submission, `eth_getTransactionReceipt` for confirmation). Two warm-up
records were migrated first and excluded from the statistics; 10 measured
records follow. The E2E total is `off-chain + commitment + on-chain`. An
optional payload SHA-256 re-derivation (0.154 ms mean) is recorded but
excluded from the total. After migration, every record was verified outside
the timing windows: on-chain state `MIGRATED`, stored `wrappedDekHash` equal
to the submitted commitment, the re-wrapped DEK decrypting under the target
key to the original DEK, and the payload decrypting to the original
plaintext, 10/10 in each check.

Table 12 decomposes the per-record E2E migration (N = 10, 256 KiB
payload, sidecar DEK re-wrap path); all values are copied from
`aws_anvil_e2e_summary.csv`.

**Table 12.** Per-record decomposition of the integrated end-to-end migration (N = 10, 256 KiB).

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

Table 13 reports the gas of the measured on-chain transaction in the same
run (`aws_anvil_e2e_summary.csv`).

**Table 13.** recordMigration gas in the integrated run (N = 10).

| `recordMigration` gas (N = 10) | Value |
| --- | ---: |
| Mean | 52,112.8 |
| Stddev | 8.39 |
| p50 | 52,114 |
| Minimum | 52,096 |
| Maximum | 52,120 |
| Observed span | 24 gas (0.046% of mean) |

Three observations follow. First, in this sidecar path the E2E per-record
cost is almost entirely AWS network and service time: the two S3 round trips
alone account for 73.29% of the total (261 ms for `PutObject` and 138
ms for `GetObject`), and KMS `ReEncrypt` adds 22.89%, so 96.18% of a
migration is off-chain. The registry therefore adds auditability at about
4% of the per-record cost, and its gas is not the binding constraint at one
worker. Second, the on-chain segment is dominated by client-side transaction
construction and signing (18.858 of 20.570 ms); Anvil includes the
transaction in the same RPC call, so confirmation itself costs 0.583 ms.
This decomposition means the measured 3.78% share is a local-client upper
bound for the on-chain portion rather than a chain-execution cost. Third, the
migration gas is stable across the run: a 24-gas spread over 10
transactions (0.046% of the mean), consistent with the 52,120 gas row of
Section 4.7, where the small variation comes from zero-byte refunds in the
stored commitment word.

The composed off-chain latency agrees with the independent Section 4.6 run
at the same payload size: 137.70 versus 141.47 ms for `GetObject`,
124.58 versus 126.11 ms for `ReEncrypt`, and 261.13 versus 267.13 ms
for `PutObject` (p50, 256 KiB `sidecar_dek_rewrap`), that is, within 4%
despite a different run, bucket, and host session. This agreement is the
strongest evidence in this study that the off-chain cost is a stable service
property and not a measurement artifact.

The claim is bounded: one run of 10 records at 256 KiB on the sidecar
path, one host, and a single-node local chain whose blocks are mined on
submission. Public-testnet block times, mempool queueing, multi-node
propagation, and gas-price bidding are not measured here, and the client-side
signing term is a local-subprocess measurement.

### 4.9 Pre-registered hypothesis decisions

The artifact-derived decisions in `hypotheses.json` accept H1 through H5 for
the recorded experiment. For H1, the observed DEK-only rewrite ratio was 1.0 relative to
`N` times the measured wrapped-DEK size, and the makespan ratio was
1.036 relative to the `2N/K` reference. For H2, the `E_w` reduction relative to A0
was 0.4462. For H3, the reduction relative to A1 was
0.6909, with an A2 exclusion rate of 0.7634. For H4, the
register gas spread was 1.647 × 10⁻⁴, the maximum shred gas
31634, and the minimum register gas 72870. For H5, the
hybrid-to-RSA-3072 wrapped-size ratio was 3.073 and the native
re-wrap p50 ratio 0.1164.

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
  at 1 MB/s A3 is above A2, and the crossover depends on KMS capacity.
- **Local storage calibration and end-to-end storage benchmark (A.2, A.3):**
  the DEK-only re-wrap writes 1148 bytes for both 4096- and
  262144-byte payloads, whereas rotation writes the complete envelope; the
  Ubuntu execution environment reproduces this byte-level distinction.
- **Small-N exact oracle (A.4):** C1 matched the enumerated optimum in all
  20 runs; A1 and A3 show nonzero gaps, so they are practical policy rules,
  not exact optimizers.
- **Workers (A.6) and workload scale (A.7):** the exposure ranking
  A3 < A2 < C1 < A1 < A0 is unchanged at one and four workers and from
  N = 1000 to N = 100000.
- **Workload profiles (A.8):** A3 remains lowest in three of five synthetic
  profiles but is above A2 in the payload-heavy and recent-record profiles.
- **Independent Ubuntu M2 runtime (A.9):** 24 of 26 paired deterministic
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
the payload. A3 demonstrates the opposite trade-off: its adaptive ordering
can produce a lower `E_w` in the selected scenario, but its payload
rewrite bytes and modeled IO utilization increase. The M2 result is useful
as a resource decomposition, not as a vendor or hardware benchmark, because
the IO rate is an assumed model parameter and CPU service is drawn from M1
measurements. The IO sensitivity makes the trade-off explicit: at the lowest
assumed rate, A3 loses its advantage over A2. The two-factor sensitivity further shows that the
crossover depends on KMS capacity: increasing QPS can make payload IO the
binding constraint, while low QPS can hide that penalty behind KMS service
time. A deployment decision therefore needs estimates of both storage throughput
and KMS capacity, rather than treating payload rotation as universally
beneficial. The local calibration is useful as a host-specific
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
deterministic scheduler simulation driven by an independent native re-wrap
calibration and assumed IO rates; while Section 4.6 grounds individual KMS
and S3 operation latencies in real AWS `ap-northeast-2` measurements, no
multi-thousand-record fleet migration was executed on live cloud accounts.
The AWS evidence is therefore limited to 100 calls per KMS
operation, 20 trials per S3 mode and size, and one integrated run of 10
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
Section 4.8 covers 10 records of one size (256 KiB) on the sidecar path
in a single run: multi-node public-testnet propagation latency, block times,
mempool queueing, and gas-price bidding remain unmeasured, and the on-chain
share reported there includes local client-side signing rather than chain
execution alone. Finally, the
local hybrid combination uses X25519, ML-KEM-768, and HKDF-SHA256 as recorded
in the repository; it is not a standardized construction and is not presented as one. Its combiner is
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

The committed artifacts from M1–M3, the calibration and the repeated
simulations support three conclusions. First, native ML-KEM-768 and the local hybrid construction can be integrated into
an AES-GCM envelope that re-wraps the DEK without rewriting the payload.
Second, retention-aware ordering narrows the modeled future exposure window,
while expiry exclusion adds a larger conditional reduction only under its
explicit policy assumption. Third, a local registry can record migration and
controlled shredding transitions at approximately stable gas across the
tested record levels, while preserving a commitment for audit verification.
The supplementary analyses add four qualifications. The continuous C1
check indicates that A1 should be interpreted as a transparent policy
heuristic, not an optimal scheduler. The workload-scale experiment preserved
the exposure ranking from N = 1000 through N = 100000, and the A3
equivalence check confirmed that the faster implementation selects the same
records as the original adaptive routine. The independent workload profiles
show that A3 is conditional: it loses to A2 when payload rotation becomes the
dominant modeled cost. Finally, the independent Ubuntu M2 runtime reproduced
the primary exposure ordering and deterministic policy outputs, while
confirming that scale wall time is host-specific rather than a portable
capacity claim.

These conclusions do not claim retroactive protection against harvested
copies, legal validity of the retention policy, or mathematical proof of
deletion. Section 4.6 validates single-record KMS and S3 envelope latencies
in AWS `ap-northeast-2`, Section 4.8 measures the composed off-chain and
on-chain migration path (544.19 ms per record, 96.18% of it off-chain,
52,112.8 gas on chain) on a local registry, and Section 3.5 applies
Smith's rule to identify the single-bottleneck regimes in which WSPT ordering
is optimal. Validation on a production-scale fleet, propagation latency on a multi-node
public test network, and calibration against real insurer workloads remain
future work.

## Appendix A. Supplementary sensitivity and replication results

This appendix contains the sensitivity and replication analyses summarized in
Section 4.10. They are reported in full because they bound the main claims,
but none of them changes the primary exposure ordering of Section 4.2.

### A.1 IO-parameter sensitivity

The default M2 IO rate is an assumed model parameter. To test whether the
policy ranking depended on that assumption, the same 30 seeds were evaluated
at four IO rates while holding Q-day 2033, KMS 200 QPS, and one worker
constant. Table 14 reports 30-seed means; the full intervals are in
`m2_io_sensitivity_summary.csv`.

**Table 14.** IO-rate sensitivity (30-seed means).

| Assumed IO rate (MB/s) | A1 E_w | A2 E_w | A3 E_w | C1 E_w | A3 IO utilization (%) |
|---:|---:|---:|---:|---:|---:|
| 1 | 3.613 × 10⁻⁴ | 1.121 × 10⁻⁴ | 1.233 × 10⁻⁴ | 2.677 × 10⁻⁴ | 43.63 |
| 5 | 3.319 × 10⁻⁴ | 1.030 × 10⁻⁴ | 9.139 × 10⁻⁵ | 2.459 × 10⁻⁴ | 13.41 |
| 50 | 3.252 × 10⁻⁴ | 1.009 × 10⁻⁴ | 8.422 × 10⁻⁵ | 2.410 × 10⁻⁴ | 1.525 |
| 500 | 3.246 × 10⁻⁴ | 1.007 × 10⁻⁴ | 8.350 × 10⁻⁵ | 2.405 × 10⁻⁴ | 0.1546 |

The main qualitative result is conditional: A3 is below A2 at 5 MB/s and
above A2 at 1 MB/s because payload rewriting becomes more costly under the
slower assumed storage rate. A1, A2, and C1 preserve their relative ordering
across all four scenarios. Thus A3 is a storage-dependent optimization, not
a uniformly superior policy.

### A.2 Local synthetic-envelope storage calibration

The storage calibration measured actual local file operations using only
synthetic ciphertext and wrapped-DEK bytes sized from the native M1 artifact.
DEK-only re-wrapping updated the wrapped-DEK region in place; rotation wrote a
complete temporary envelope and atomically replaced the original. Table 15 reports the results.

**Table 15.** Local synthetic-envelope storage calibration.

| Operation | Logical rewrite bytes | File-write bytes | p50 (µs) | p95 (µs) | Logical throughput at p50 (MiB/s) |
|---|---:|---:|---:|---:|---:|
| DEK-only in-place | 1148 | 1148 | 3968.85 | 5010.11 | 0.2759 |
| Payload rotation + atomic replace | 5280 | 5280 | 3855.55 | 4609.08 | 1.306 |

These values characterize this host's temporary filesystem, buffering, and
`fsync` behavior for the synthetic fixture. They do not estimate production
object storage, a vendor KMS, or a durable storage service. The calibration
nevertheless confirms that DEK-only and payload rotation have distinct write
paths and should not be represented by one universal IO assumption.

### A.3 End-to-end envelope storage benchmark

The byte-level calibration was supplemented with an end-to-end benchmark that
called the repository's actual `seal`, `rewrap`, `rotate`, and
`open_envelope` paths. It covered RSA-3072-OAEP, native ML-KEM-768, and the
local X25519+ML-KEM hybrid, with synthetic plaintext sizes of 4096 and
262144 bytes. Each of the 18 suite-size-operation conditions used 1000
measurements after 50 warm-ups, `fsync`, and post-run decryption
verification.

The native ML-KEM rows in Table 16 show the storage distinction directly. The
complete suite comparison is in `m1_storage_e2e.csv`.

**Table 16.** End-to-end envelope storage benchmark, native ML-KEM-768 rows (Windows host).

| Operation | Payload bytes | p50 (µs) | p95 (µs) | File-write bytes | Verification |
|---|---:|---:|---:|---:|---|
| Seal + atomic write | 4096 | 4189.85 | 5405.9 | 5321 | true |
| DEK-only re-wrap in place | 4096 | 10034.35 | 15001.84 | 1148 | true |
| Payload rotation + atomic replace | 4096 | 12851.15 | 17191.635 | 5321 | true |
| Seal + atomic write | 262144 | 5282.5 | 6752.25 | 263369 | true |
| DEK-only re-wrap in place | 262144 | 12869.1 | 16984.895 | 1148 | true |
| Payload rotation + atomic replace | 262144 | 14126.15 | 18894.80 | 263369 | true |

The measured re-wrap file write remains 1148 bytes for both payload sizes,
whereas rotation writes the complete 263369-byte envelope at the larger
payload size. This is an actual cryptographic-and-file-path validation of the
DEK-only storage claim, but it remains a single-host temporary-filesystem
benchmark rather than an operational object-storage or KMS benchmark.

#### Independent Ubuntu execution environment

To reduce dependence on one operating-system execution environment, the same
18-condition benchmark was rerun in an Ubuntu 24.04.5 LTS virtual machine at
commit `77a4f67`. The run used Python 3.12.3, four virtual CPUs, native
`cryptography` ML-KEM-768, 50 warm-ups, 1,000 measurements per condition,
`fsync`, and post-run decryption verification. The result is preserved
separately in `m1_storage_e2e_linux.csv` and `m1_storage_e2e_linux.json`; all
18 rows passed verification (Table 17).

**Table 17.** End-to-end envelope storage benchmark, native ML-KEM-768 rows (Ubuntu VM).

| Operation | Payload bytes | p50 (µs) | p95 (µs) | File-write bytes | Verification |
|---|---:|---:|---:|---:|---|
| Seal + atomic write | 4096 | 5130.98 | 8610.92 | 5321 | true |
| DEK-only re-wrap in place | 4096 | 5268.70 | 7713.47 | 1148 | true |
| Payload rotation + atomic replace | 4096 | 5109.59 | 8247.55 | 5321 | true |
| Seal + atomic write | 262144 | 6455.90 | 9157.64 | 263369 | true |
| DEK-only re-wrap in place | 262144 | 5313.54 | 7754.16 | 1148 | true |
| Payload rotation + atomic replace | 262144 | 6636.58 | 9314.91 | 263369 | true |

This is an independent execution environment, not an independent physical
hardware replication: the VM ran on the same Windows host. The Windows and
Linux latency distributions are therefore kept separate and are not pooled.
The Linux run reproduces the byte-level distinction between DEK-only re-wrap
and payload rotation, while the storage result remains specific to each
temporary filesystem.

### A.4 Small-N exact scheduling oracle

To distinguish a policy heuristic from an ordering artifact, a separate exact
enumeration evaluated `N ∈ {5, 6, 7, 8}` and seeds 42–46. For each arm,
all permutations of that arm's eligible records were simulated under the same
Q-day, KMS rate, worker count, IO rate, timing source, exclusion set, and
rotation flag. The oracle therefore varies order only; it is not a
full-scale optimization or a claim about production scheduling.

Table 18 reports the five-seed mean relative gap between the registered
ordering and the best enumerated ordering at N = 8, together with the mean
rank of the registered ordering among all permutations. Exact-oracle intervals
and all smaller sizes are in `m2_exact_oracle_summary.csv`.

**Table 18.** Small-N exact-oracle gap at N = 8 (five-seed means).

| Arm | Relative E_w gap to exact oracle | Registered-order rank |
|---|---:|---:|
| A0 FIFO | 0.5499 | 25785.6 / 40320 |
| A1 tiered | 0.1224 | 535.2 / 40320 |
| A2 expiry exclusion | 0.06615 | 2.4 |
| A3 adaptive + rotation | 0.04231 | 2.4 |
| B1 EDF | 0.6821 | 40320 / 40320 |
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
factorial sensitivity over KMS 50, 200, and 1000 QPS and assumed IO
rates 1, 5, 50, and 500 MB/s, using the same 30 seeds, Q-day 2033,
and one worker. Table 19 reports the 30-seed mean difference
`A3 E_w - A2 E_w` in modeled exposure-days; negative values favor A3.

**Table 19.** Mean A3 E_w minus A2 E_w by KMS QPS and assumed IO rate (exposure-days).

| KMS QPS \ IO (MB/s) | 1 | 5 | 50 | 500 |
|---:|---:|---:|---:|---:|
| 50 | −4.001 × 10⁻⁵ | −6.277 × 10⁻⁵ | −6.789 × 10⁻⁵ | −6.840 × 10⁻⁵ |
| 200 | 1.117 × 10⁻⁵ | −1.159 × 10⁻⁵ | −1.671 × 10⁻⁵ | −1.722 × 10⁻⁵ |
| 1000 | 2.481 × 10⁻⁵ | 2.055 × 10⁻⁶ | −3.066 × 10⁻⁶ | −3.578 × 10⁻⁶ |

The interaction is substantive rather than a formatting artifact. At 50
QPS, A3 is below A2 at all four IO rates; at 200 QPS it is below A2 from
5 MB/s upward; and at 1000 QPS it is below A2 only from 50 MB/s
upward. A1, A2, and C1 retain the same relative ordering in all 12 cells.
Both QPS and IO are assumed model parameters, not vendor measurements; the
full arm-by-cell means and intervals are in
`m2_qps_io_sensitivity_summary.csv`.

### A.6 Worker-parallelism sensitivity

The primary M2 configuration uses one worker, so a separate 30-seed run
compared one and four workers at Q-day 2033, KMS 200 QPS, and the assumed
IO rate of 5 MB/s. Table 20 reports mean `E_w` in exposure-days.

**Table 20.** Worker-parallelism sensitivity (mean E_w, exposure-days).

| Workers | A0 FIFO | A1 tiered | A2 expiry exclusion | A3 adaptive + rotation | C1 continuous |
|---:|---:|---:|---:|---:|---:|
| 1 | 5.994 × 10⁻⁴ | 3.319 × 10⁻⁴ | 1.030 × 10⁻⁴ | 9.139 × 10⁻⁵ | 2.459 × 10⁻⁴ |
| 4 | 5.786 × 10⁻⁴ | 3.203 × 10⁻⁴ | 9.941 × 10⁻⁵ | 8.236 × 10⁻⁵ | 2.373 × 10⁻⁴ |

The exposure ranking is unchanged: A3 < A2 < C1 < A1 < A0. Increasing
workers reduced the mean `E_w` by 3.48%–9.89% across the arms, with the
largest modeled reduction for A3. At four workers, KMS utilization reached
99.9996% for A0/A1/C1, 99.998% for A2, and
99.92% for A3, while
A3 IO utilization rose from 13.41% to
15.67%. Thus additional workers move the model toward a KMS
bottleneck rather than providing an unqualified linear speedup. Worker count
is an assumed simulator parameter; the full intervals are in
`m2_worker_sensitivity_summary.csv`.

### A.7 Workload-scale sensitivity and A3 implementation check

To test whether the policy conclusions were tied to the primary N = 10000
workload, we repeated the M2 simulation at N = 1000, 10000, and 100000
with seeds 42–46, Q-day 2033, KMS 200 QPS, one worker, and the
assumed IO rate of 5 MB/s. Table 21 reports mean `E_w` in exposure-days.

**Table 21.** Workload-scale sensitivity (mean E_w, exposure-days).

| N | A0 FIFO | A1 tiered | A2 expiry exclusion | A3 adaptive + rotation | C1 continuous |
|---:|---:|---:|---:|---:|---:|
| 1000 | 5.972 × 10⁻⁵ | 3.306 × 10⁻⁵ | 1.033 × 10⁻⁵ | 9.244 × 10⁻⁶ | 2.461 × 10⁻⁵ |
| 10000 | 5.996 × 10⁻⁴ | 3.312 × 10⁻⁴ | 1.029 × 10⁻⁴ | 9.153 × 10⁻⁵ | 2.452 × 10⁻⁴ |
| 100000 | 5.991 × 10⁻³ | 3.318 × 10⁻³ | 1.031 × 10⁻³ | 9.134 × 10⁻⁴ | 2.458 × 10⁻³ |

The policy ranking is unchanged at all three scales: A3 < A2 < C1 < A1 <
A0. From N = 1000 to 10000, mean `E_w` increased by 9.902
to 10.04 times across the five arms; from N = 10000 to
100000, the corresponding range was 9.978 to
10.02 times. The A3 reduction relative to A2 was
10.56%, 11.06%, and 11.39% at
the three scales, respectively. These results support scale robustness of
the exposure ordering under this workload model, not a production capacity
forecast.

The scale runner used an O(`N log N`) implementation of the registered A3
priority rule for the larger workloads. A regression comparison against the
original adaptive selector matched all record IDs for N = 1000 and seeds
42–46; the equivalence evidence is in
`m2_scale_a3_equivalence.csv`. At N = 100000, mean selection wall time ranged
from 41.31 ms for A0 to 487.68 ms for A3 on this host. These wall
times are implementation-cost indicators for one Windows host, not service
throughput or a KMS benchmark. The full runs and five-seed intervals are in
`m2_scale_sensitivity_runs.csv` and `m2_scale_sensitivity_summary.csv`.

### A.8 Independent workload-model sensitivity

Seed replication alone does not test whether the conclusions depend on one
retention and payload generator. We therefore held N = 10000, Q-day 2033,
KMS 200 QPS, one worker, and assumed IO 5 MB/s fixed while varying five
synthetic workload profiles over the same 30 seeds (42–71): the default
reference, short-retention-heavy, long-retention-heavy, payload-heavy, and
recent-record profiles. These are assumed scenarios, not fitted insurer data. Table 22 reports the results.

**Table 22.** Independent workload-profile sensitivity.

| Workload profile | A2 `E_w` | A3 `E_w` | C1 `E_w` | A3 vs A2 | `E_w` ranking |
|---|---:|---:|---:|---:|---|
| Default reference | 1.030 × 10⁻⁴ | 9.139 × 10⁻⁵ | 2.459 × 10⁻⁴ | 11.26% lower | A3 < A2 < C1 < A1 < A0 |
| Short-retention-heavy | 1.591 × 10⁻⁵ | 1.506 × 10⁻⁵ | 2.860 × 10⁻⁴ | 5.307% lower | A3 < A2 < C1 < A1 < A0 |
| Long-retention-heavy | 3.901 × 10⁻⁴ | 3.342 × 10⁻⁴ | 3.505 × 10⁻⁴ | 14.34% lower | A3 < C1 < A2 < A1 < A0 |
| Payload-heavy | 1.030 × 10⁻⁴ | 1.267 × 10⁻⁴ | 2.459 × 10⁻⁴ | 23.09% higher | A2 < A3 < C1 < A1 < A0 |
| Recent records | 2.117 × 10⁻⁴ | 2.264 × 10⁻⁴ | 3.306 × 10⁻⁴ | 6.933% higher | A2 < A3 < C1 < A1 < A0 |

The results qualify, rather than universally strengthen, the A3 claim. A3
remained the lowest-exposure arm in the default, short-retention-heavy, and
long-retention-heavy profiles, but A2 was lower under payload-heavy and
recent-record profiles. In the payload-heavy profile, A3 IO utilization
reached 42.56%, compared with 13.41% in the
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
the Windows artifact (Table 23).

**Table 23.** Ubuntu M2 replication of the representative scenario.

| Arm | Linux `E_w` |
|---|---:|
| A0 FIFO | 6.004 × 10⁻⁴ |
| A1 tiered | 3.325 × 10⁻⁴ |
| A2 expiry exclusion | 1.028 × 10⁻⁴ |
| A3 adaptive rotation | 9.023 × 10⁻⁵ |
| B1 EDF | 9.537 × 10⁻⁴ |

Across 26 paired deterministic CSV outputs, 24 were byte-identical. The two
scale CSVs differed only in `selection_wall_ms` and `simulation_wall_ms`,
which are host-specific implementation-time measurements; the exposure,
resource, robustness, workload, and exact-oracle values were not pooled across
hosts. The replication therefore strengthens runtime reproducibility, but it
is not an independent physical-hardware replication because the VM ran on the
same Windows machine.

## Appendix B. Artifact provenance

All experimental numerical values in this draft are copied from the following
committed artifacts. Values in the text and tables are rounded for display
(generally to four significant figures); full-precision values are in the
cited artifacts:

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
- AWS `ap-northeast-2` benchmark: `aws_kms_latency.csv`,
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
analysis, Investigation, Data curation, Writing – original draft, Writing –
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
