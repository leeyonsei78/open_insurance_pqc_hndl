# Cover Letter — *Journal of Network and Systems Management* (Springer)

Dear Professor Badonnel,

Please find enclosed my manuscript entitled **"Retention-Aware Scheduling of Post-Quantum Key Re-wrapping against Harvest-Now-Decrypt-Later Exposure: Cloud KMS/S3 Validation and On-Chain Audit for Long-Term Insurance Records"** for consideration for publication in the *Journal of Network and Systems Management*.

Records that must be kept for decades are stored in networked cloud services whose data keys are still wrapped with RSA or elliptic-curve keys. Copies harvested today can be decrypted after a post-quantum transition, and migration guidance such as NIST IR 8547 treats the transition as an organizational and engineering programme without saying which stored records to re-wrap first. The manuscript addresses that gap:

1. **It formulates post-quantum re-wrapping as a scheduling problem** whose objective is the retention-weighted area of the harvest-now-decrypt-later exposure window, and it states when a classical ordering rule is optimal and when the problem becomes NP-hard.
2. **It shows that the order matters in a non-obvious way.** On a synthetic long-retention ledger, earliest-expiry-first ordering raises retention-weighted exposure by 59% relative to first-in-first-out order, while retention tiers with expiry exclusion reduce it by 83%. Pre-registered follow-up experiments show the ordering holding across 30 seeds, at ten million records, against an emulated rate-limited key service over TCP, and in a 1,000-record migration on live AWS KMS and S3 in the Seoul region.
3. **It measures the cost model on live cloud services**: on AWS KMS and S3 (ap-northeast-2), a single `ReEncrypt` call halves KMS latency (124.61 ms median versus 244.52 ms for `Decrypt` plus `GenerateDataKey`), and DEK-only re-wrapping latency stays roughly flat from 4 KiB to 4 MiB objects. In the 1,000-record migration, 4 and 16 client workers raise throughput from 1.76 to 7.27 and 29.25 migrations per second at a median of about 540 ms per migration, expiry exclusion reduces weighted exposure by 0.79–0.83 relative to FIFO, and earliest-expiry-first remains 1.58–1.84 times above FIFO.
4. **It records migration and crypto-shredding on an EVM registry** that stores only salted commitments, at measured gas cost, examines its security properties one by one, and states what such a record does not prove.

I believe the work fits the journal's scope as a study of migration and security management for a distributed key-management and object-storage service: it examines how a networked cloud service can move to NIST FIPS 203 ML-KEM-768 in the order that most reduces exposure, and how the operation can be recorded for audit. The manuscript is original, has not been published previously, and is not under consideration elsewhere. All code, synthetic data and artifacts are publicly available; no real customer or insurer data were used. I request publication under the standard subscription model.

Sincerely,

Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
Email: privat@naver.com
ORCID: https://orcid.org/0009-0001-2693-1482
