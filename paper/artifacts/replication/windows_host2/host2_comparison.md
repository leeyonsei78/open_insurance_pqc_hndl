# Windows host2 comparison

- Branch: `experiment/windows-host2`
- Initial host2 artifact commit: `5a5398c`
- Representative host2 M2 run commit: `8666fd67660675872132f7e1176f12cf552a62d5`
- Primary representative M2 run commit: `421c30d3b1986dcd9bbef11aac614e29e983180f`
- Primary artifact: `paper/artifacts/`
- Host2 artifact: `paper/artifacts/replication/windows_host2/`

## Environment

- OS: primary `Windows-11-10.0.26200-SP0`; host2 `Windows-11-10.0.26200-SP0`
- CPU: primary `Intel64 Family 6 Model 151 Stepping 5, GenuineIntel`; host2 `AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD`
- Logical CPUs: primary `12`; host2 `16`
- RAM: primary `31.838 GiB`; host2 `13.841 GiB` from the refreshed M0 environment check, corroborating the Task Manager display of `13.8 GB`
- Python: primary `3.13.3`; host2 `3.13.4`
- `cryptography`: `51.0.1` on both hosts
- `kyber-py`: `1.2.0` on both hosts
- Foundry: `forge 1.10.1`, `anvil 1.10.1` on host2
- Backend: `native`; host2 also passed the `kyber-py` fallback round trip
- Environment sources: primary `paper/artifacts/env_notes.md`; host2 `env_notes.md` and `m0_smoke.json`

## M2 deterministic comparison

- Policy ordering was unchanged: `A0` FIFO, `A1` P30-to-P10-to-P5, `A2` A1 with Q-day exclusions, `A3` adaptive risk-per-rewrite-byte among A2-eligible records, and `B1` earliest-expiry-first.
- Representative ledger SHA-256: primary and host2 both `b2839f17f81b746bb6432582b2e0593f6bfa30a08c893142bd10e07b1989daa0`.
- M2 timing source: host2 intentionally used the committed primary `paper/artifacts/microbench.csv` and primary rewrap calibration, as required by `REPLICATION_WINDOWS.md`.

| Arm | Primary `E_w_days` | Host2 `E_w_days` |
| --- | ---: | ---: |
| A0 | 0.0005994410126541649 | 0.0005994410126541649 |
| A1 | 0.000331854372659717 | 0.000331854372659717 |
| A2 | 0.00010298410425988334 | 0.00010298410425988334 |
| A3 | 9.139264448687126e-05 | 9.139264448687126e-05 |
| B1 | 0.0009533544567343652 | 0.0009533544567343652 |

The values above are from `m2_robustness_summary.csv` and `m2_robustness_windows_host2_summary.csv`.

- Ledger and arm ordering were reproduced.
- Raw working-tree CSV files were not byte-identical because the primary checkout had CRLF while generated host2 CSV files used LF. `git diff --no-index --ignore-space-at-eol` reported no content differences for representative exposure, bottleneck, Q-day, robustness-run, and continuous-baseline CSVs.
- Primary representative files: `paper/artifacts/m2_exposure.csv`, `paper/artifacts/m2_bottleneck.csv`, `paper/artifacts/m2_qday_sensitivity.csv`.
- Host2 representative files: `m2_exposure.csv`, `m2_bottleneck.csv`, `m2_qday_sensitivity.csv`.

## Host-specific measurements

- M1 latency is host-specific and is not pooled with the primary host. Host2 results are in `microbench.csv` and `size_table.csv`.
- Storage latency is host-specific and is not pooled with the primary host. Host2 results are in `m1_storage_calibration.csv` and `m1_storage_e2e_windows_host2.csv/json`.
- Host2 M1 benchmark manifest: `run_manifest.json`, run `20261206T065930Z-M1-microbench-n1000-warmup50`.
- Host2 M2 representative manifest: `run_manifest.json`, run `20261206T070513Z-M2-n10000-seed42`.
- The primary and host2 CPU, Python version, filesystem, and line-ending differences are possible sources of host-specific M1 variation.
- No production data, external RPC, operational KMS/HSM, private key, or DEK was used.
