# Cover Letter — *Computer Standards & Interfaces* (Elsevier)

Dear Editor-in-Chief,

Please find enclosed our manuscript entitled **"Policy-Aware Tiered Re-wrapping and On-Chain Crypto-Shredding for Long-Term Insurance Records against HNDL Threats"** for consideration for publication in *Computer Standards & Interfaces*.

Long-retention financial and insurance records face an urgent Harvest-Now-Decrypt-Later (HNDL) exposure window ahead of post-quantum cryptography (PQC) transitions standardized by NIST FIPS 203 (ML-KEM) and NIST IR 8547. In this manuscript, we design, implement, and evaluate a policy-aware migration architecture that:

1. **Separates DEK re-wrapping from payload re-encryption** using NIST FIPS 203 ML-KEM-768 and a hybrid X25519+ML-KEM-768 envelope construction, closing future HNDL exposure windows without rewriting multi-megabyte payloads.
2. **Proves formal scheduling optimality and characterizes two-stage boundaries**: we prove (Theorem 1) via adjacent pairwise interchange that Risk-Weighted Shortest Processing Time (WSPT) is globally optimal in any single-bottleneck regime (verified against exhaustive 7! enumeration), while characterizing the mixed two-stage flow-shop crossover ($F2 \mid \mid \sum w_i C_i$).
3. **Validates cloud KMS and object-storage bottlenecks on real AWS infrastructure (`ap-northeast-2`)**: `ReEncrypt` cuts KMS round-trip latency in half (`124.61` ms p50 vs `244.52` ms for `Decrypt` + `GenerateDataKey`), and DEK-only S3 migration remains $O(1)$ across `4 KiB` to `4 MiB` (`1.78x`--`1.91x` speedup over full-payload rotation at `4 MiB`).
4. **Records tamper-evident migration and crypto-shredding commitments** on an EVM-compatible registry at stable gas cost while explicitly bounding what on-chain crypto-shredding does and does not prove.

We believe this work aligns directly with *Computer Standards & Interfaces*' scope on security protocols, PQC migration standards, and distributed ledger interfaces. This manuscript is original, has not been published previously, and is not under consideration elsewhere. We request publication under the standard **Subscription** model.

Sincerely,

Jong-Jae Lee
Graduate School of Information, Yonsei University, Seoul, Republic of Korea
Email: leeyonsei78@gmail.com
ORCID: https://orcid.org/0009-0001-2693-1482
