# Cover Letter — *Journal of Network and Systems Management* (Springer)

Dear Professor Badonnel,

Please find enclosed my manuscript entitled **"Managing the Post-Quantum Key Transition in Cloud Storage Services: Retention-Aware Scheduling of ML-KEM-768 Re-wrapping with KMS/S3 Validation and On-Chain Audit"** for consideration for publication in the *Journal of Network and Systems Management*.

Records that must be kept for decades are held in networked cloud services whose data-encryption keys are still wrapped with RSA or elliptic-curve keys. Copies harvested today can be decrypted after a post-quantum transition, and migration guidance such as NIST IR 8547 treats the transition as an organizational and engineering programme without saying which stored records to re-wrap first. The manuscript addresses that gap as a network and systems management problem:

1. **It formulates post-quantum re-wrapping as a scheduling problem** whose objective is the retention-weighted area of the harvest-now-decrypt-later exposure window, and it states when a classical ordering rule is optimal and when the problem becomes NP-hard.
2. **It quantifies how management policy changes the exposure window.** On a synthetic long-retention ledger, the naive earliest-expiry-first order — the reverse of Smith's rule under the retention-weighted objective — raises exposure by 59% relative to FIFO, while an eligibility policy that excludes 7,634 records expiring before Q-day lowers it by 83% (FIFO over the same eligible set gives 1.007×10⁻⁴ versus 1.029×10⁻⁴ for tiered A2, so this is an eligibility effect, not an ordering effect). Pre-registered follow-up runs show the ranking across 30 seeds, at ten million records, against an emulated rate-limited key service over TCP, and in a 1,000-record migration on live AWS KMS and S3 in the Seoul region.
3. **It measures the cost model on live cloud services**: on AWS KMS and S3 (ap-northeast-2), a single `ReEncrypt` call halves KMS latency (124.61 ms median versus 244.52 ms for `Decrypt` plus `GenerateDataKey`), and DEK-only re-wrapping latency stays roughly flat from 4 KiB to 4 MiB objects. In the 1,000-record migration, 4 and 16 client workers raise throughput from 1.76 to 7.27 and 29.25 migrations per second at a median of about 540 ms per migration, expiry exclusion reduces weighted exposure by 0.787–0.832 relative to FIFO, and earliest-expiry-first remains 1.58–1.84 times above FIFO.
4. **It records migration and crypto-shredding on an EVM registry** that stores only salted commitments, at measured gas cost, examines its security properties one by one, and states what such a record does not prove.

I believe the work fits the journal's stated focus on management issues and solutions: it evaluates management decisions for a networked key service — eligibility policy, ordering under a KMS quota, worker concurrency, and audit evidence — with live cloud measurements and explicit limits. The manuscript is original, has not been published previously, and is not under consideration elsewhere. All code, synthetic data and artifacts are publicly available (tag `jnsm-v2`); no real customer or insurer data were used. I request publication under the standard subscription model.

Sincerely,

Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
Email: privat@naver.com
ORCID: https://orcid.org/0009-0001-2693-1482
