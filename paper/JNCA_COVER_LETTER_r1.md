# Cover Letter (r1) — *Journal of Network and Computer Applications* (Elsevier)

Dear Editor-in-Chief,

Please find enclosed my manuscript entitled **"Retention-Aware Scheduling of Post-Quantum Key Re-wrapping against Harvest-Now-Decrypt-Later Exposure: Cloud KMS/S3 Validation and On-Chain Audit for Long-Term Insurance Records"** for consideration for publication in the *Journal of Network and Computer Applications*.

Records that must be kept for decades are stored in networked cloud services whose data keys are still wrapped with RSA or elliptic-curve keys. Copies harvested today can be decrypted after a post-quantum transition, and migration guidance such as NIST IR 8547 treats the transition as an organizational and engineering programme without saying which stored records to re-wrap first. The manuscript addresses that gap:

1. **It formulates post-quantum re-wrapping as a scheduling problem** whose objective is the retention-weighted area of the harvest-now-decrypt-later exposure window, and it states when a classical ordering rule is optimal and when the problem becomes NP-hard.
2. **It shows that the order matters in a non-obvious way.** On a synthetic long-retention ledger, earliest-expiry-first ordering raises retention-weighted exposure by 59% relative to first-in-first-out order, while retention tiers with expiry exclusion reduce it by 83%. Pre-registered follow-up runs show the ordering holding across 30 seeds, at ten million records, and against an emulated rate-limited key service that runs the real re-wrap cryptography over TCP with 5–150 ms round trips.
3. **It checks the cost model on live cloud services**: on AWS KMS and S3 (ap-northeast-2), a single `ReEncrypt` call halves KMS latency (124.61 ms median versus 244.52 ms for `Decrypt` plus `GenerateDataKey`), and DEK-only re-wrapping latency stays roughly flat from 4 KiB to 4 MiB objects.
4. **It records migration and crypto-shredding on an EVM registry** that stores only salted commitments, at measured gas cost, analyses its security property by property, and states what such a record does not prove.

I believe the work fits the journal's scope on cloud computing models and applications of security in computer networks: it studies how a networked key-management and object-storage service can be migrated to NIST FIPS 203 ML-KEM-768 in the order that most reduces exposure. All code, synthetic data and artifacts are public. This manuscript is original, has not been published previously, and is not under consideration elsewhere. I request publication under the standard **Subscription** model.

Sincerely,

Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
Email: privat@naver.com
ORCID: https://orcid.org/0009-0001-2693-1482
