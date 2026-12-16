# Cover Letter (r1) — *Computer Standards & Interfaces* (Elsevier)

Dear Editor-in-Chief,

Please find enclosed my manuscript entitled **"Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against Harvest-Now-Decrypt-Later Threats"** for consideration for publication in *Computer Standards & Interfaces*.

Long-retention financial and insurance records face an urgent Harvest-Now-Decrypt-Later (HNDL) exposure window ahead of post-quantum cryptography (PQC) transitions standardized by NIST FIPS 203 (ML-KEM) and NIST IR 8547. In this manuscript, I design, implement, and evaluate a policy-aware migration architecture that:

1. **Separates DEK re-wrapping from payload re-encryption** using NIST FIPS 203 ML-KEM-768 and a hybrid X25519+ML-KEM-768 envelope construction, narrowing future HNDL exposure windows without rewriting multi-megabyte payloads.
2. **Grounds the migration order in classical scheduling theory**: applying Smith's weighted shortest-processing-time (WSPT) rule, I identify the single-bottleneck regimes in which risk-weighted WSPT ordering is optimal, and I use a small-N exact oracle to measure the gap of practical policies in the mixed-bottleneck case, which is NP-hard in general.
3. **Validates cloud KMS and object-storage bottlenecks on AWS (ap-northeast-2)**: a single `ReEncrypt` call halves KMS round-trip latency (124.61 ms median versus 244.52 ms for `Decrypt` plus `GenerateDataKey`), and DEK-only S3 migration latency stays roughly flat from 4 KiB to 4 MiB (1.78x–1.91x faster than full-payload rotation at 4 MiB).
4. **Records tamper-evident migration and crypto-shredding commitments** on an EVM-compatible registry at stable gas cost while explicitly bounding what on-chain crypto-shredding does and does not prove.

I believe this work fits the journal's focus on the development and application of computing standards: it studies how the NIST post-quantum standards (FIPS 203 and NIST IR 8547) can be applied through existing key-management and storage interfaces (AWS KMS, S3 and an EVM registry) for long-retention records. This manuscript is original, has not been published previously, and is not under consideration elsewhere. I request publication under the standard **Subscription** model.

Sincerely,

Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
Email: privat@naver.com
ORCID: https://orcid.org/0009-0001-2693-1482
