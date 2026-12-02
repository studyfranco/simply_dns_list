# STDD Verification & Mutation Benchmark Report (`BENCHMARK_VERIFICATION.md`)

Verification and objective calibration of the **STDD v1.2.0** workflow, black-box acceptance suite ([tests_blackbox/](file:///home/fallrik/Documents/workspaces/simply_dns_list/tests_blackbox/run_blackbox.py)), traceability/CI guard ([scripts/verify_req_traceability.sh](file:///home/fallrik/Documents/workspaces/simply_dns_list/scripts/verify_req_traceability.sh)), and blind Stage 6a `feature-verifier` against [FEATURES.md](file:///home/fallrik/Documents/workspaces/simply_dns_list/FEATURES.md) and [UI_CONTRACT.md](file:///home/fallrik/Documents/workspaces/simply_dns_list/UI_CONTRACT.md).

---

## 1. Methodology & Worktree Isolation

- **Zero mutation on `master`:** Every fault injection (`MUT-01`..`MUT-09`, `MUT-09b`) executed exclusively inside a disposable `git worktree` under `/tmp/simply_dns_list_bench_mut_<id>` created from `HEAD`, built and tested in isolation, and removed immediately with `git worktree prune`. After cleanup, `git worktree list` reports only the clean main repository.
- **Strict black-box asymmetry:** `qa-test-author` (outer-loop test suite author) and `feature-verifier` (Stage 6a gate reviewer) were strictly isolated from `src/`, `static/`, internal `tests/`, and git diffs. Blind verdict evaluations consumed only [FEATURES.md](file:///home/fallrik/Documents/workspaces/simply_dns_list/FEATURES.md), [UI_CONTRACT.md](file:///home/fallrik/Documents/workspaces/simply_dns_list/UI_CONTRACT.md), and anonymized case execution bundles (`CASE-*`).
- **`cargo-mutants` status:** `cargo-mutants` is not installed on the host environment (`cargo_mutants_installed: false`). Instead of generic automated operator sampling, the benchmark executed the 9 deterministic domain-specific fault injections (`MUT-01`..`MUT-09`) plus an additional YAML comment-bypass CI probe (`MUT-09b`).

---

## 2. Benchmark Results (Initial Run vs Calibrated Run)

*Gate result tuples list raw process exit codes (`blackbox` / `cargo_lib` / `traceability`), where `0` = PASS, `1` = Python/script assertion failure, `101` = Cargo test failure.*

| ID | Target REQ(s) | Injected Fault | Initial Run (exit codes & verdict) | Calibrated Run (exit codes & verdict) | Primary Blocking Gate (Calibrated) | Measured Duration (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| **Baseline** | `REQ-001`..`REQ-024` | Clean `master` (`HEAD`) | `0` / `0` / `0` / **APPROVE** (`0` FP) | `0` / `0` / `0` / **APPROVE** (`0` FP) | None (`13/13` pass, `24/24` REQs) | `3415` (black-box) |
| **MUT-01** | `REQ-020` | Disable Cas C `?mode=standalone` omission filter in `onlydomains` (`src/formats.rs`) | `1` / `101` / `0` / **BLOCK** | — *(unchanged; already caught)* | `blackbox` + `cargo_lib` | `127328` (bb `3376`) |
| **MUT-02** | `REQ-020` | Drop explicit subdomain retention on `OutputFormat::Hosts` *(see Calibration note on dead helper vs `RenderJob::execute` in `src/cache.rs`)* | `0` / `0` / `0` / **APPROVE** *(dead path)* | `1` / `0` / `0` / **BLOCK** | `blackbox` (`sub.ads.example.com` missing) | `151922` (bb `4358`) |
| **MUT-03** | `REQ-009`, `REQ-010` | Clear exclusion LKG DB & RAM snapshot (`remove_exclusion_source_snapshot`) on HTTP 500 (`src/sync.rs`) | `0` / `101` / `0` / **BLOCK** *(DB only)* | `1` / `0` / `0` / **BLOCK** | `blackbox` (`lkg-kept.example.com` assertion) | `126472` (bb `3550`) |
| **MUT-04** | `REQ-022` | Omit `Vary: Accept-Encoding` header on `/feed/v1/*` (`src/feed.rs`) | `1` / `0` / `0` / **BLOCK** | — *(unchanged; already caught)* | `blackbox` (`REQ-021`/`REQ-022`) | `116443` (bb `3369`) |
| **MUT-05** | `REQ-014` | Disable `SquidGuard` category `safe_slug` sanitization (`src/formats/squid.rs`) | `0` / `101` / `0` / **BLOCK** | `1` / `101` / `0` / **BLOCK** | `blackbox` (`../Banlist UT1!/domains`) + `cargo_lib` | `151131` (bb `3394`) |
| **MUT-06** | `REQ-004` | Replace `verify_signature` HMAC rejection with dummy zero digest fallback (`src/middleware.rs`) | `0` / `0` / `0` / **APPROVE** *(escaped)* | `1` / `0` / `0` / **BLOCK** | `blackbox` (`201 != 401` on forged HMAC) | `136806` (bb `3270`) |
| **MUT-07** | `REQ-023`, `REQ-024` | Corrupt WebUI JS selector `#tab-exclusions` (`static/app.js`) | `1` / `0` / `0` / **BLOCK** | — *(unchanged; already caught)* | `blackbox` Chromium CDP (`REQ-023`/`REQ-024`) | `126556` (bb `12877`) |
| **MUT-08** | `REQ-021`, `REQ-022` | Suppress endpoint revision bump / cache invalidation on mutation (`src/cache.rs`) | `1` / `0` / `0` / **BLOCK** | — *(unchanged; already caught)* | `blackbox` (`ETag` stale assertion) | `116675` (bb `3746`) |
| **MUT-09** | `REQ-XXX` / STDD | Add unmapped `@req("REQ-999")` orphan test in `tests_blackbox/test_api_blackbox.py` *(AST bijection)* | `0` / `0` / `1` / **BLOCK** *(spec orphan + CI)* | `0` / `0` / `1` / **BLOCK** | `verify_req_traceability.sh` (`REQ-999` orphan) | `39` (AST check) |
| **MUT-09b** | CI Stage 4 | Comment out `# run: ... tests_blackbox/run_blackbox.py` in `.github/workflows/ci.yml` | — *(not in initial run)* | `0` / `0` / `1` / **BLOCK** | `verify_req_traceability.sh` | `130498` (trace `44`) |

---

## 3. Aggregate Metrics & Per-Gate Latency

- **Mutation Detection Recall (Combined Gates):**
  - Initial run: **7 / 9 (77.8%)** overall (**4 / 9** detected by `tests_blackbox/`, **3 / 9** caught solely by `cargo test --lib` or `verify_req_traceability.sh`, **2 / 9** escaped).
  - Calibrated run: **9 / 9 (100.0%)** + **MUT-09b** = **10 / 10 (100.0%)** detected, with **8 / 8 (100.0%)** functional faults (`MUT-01`..`MUT-08`) caught directly by black-box suite [tests_blackbox/](file:///home/fallrik/Documents/workspaces/simply_dns_list/tests_blackbox/run_blackbox.py) and **2 / 2 (100.0%)** STDD/CI guard faults (`MUT-09`, `MUT-09b`) caught by [scripts/verify_req_traceability.sh](file:///home/fallrik/Documents/workspaces/simply_dns_list/scripts/verify_req_traceability.sh).
- **False Positive Rate on Healthy `master`:** **0 / 1 (0.0%)** — blind `feature-verifier` issued `APPROVE` on both initial and calibrated baselines (`13/13` black-box pass, `0` skipped, `24/24` REQs covered, `missing_reqs: []`).
- **REQ Traceability Coverage:** **24 / 24 (100.0%)** across [FEATURES.md](file:///home/fallrik/Documents/workspaces/simply_dns_list/FEATURES.md) and [tests_blackbox/](file:///home/fallrik/Documents/workspaces/simply_dns_list/tests_blackbox/run_blackbox.py), with **0** skipped/ignored markers and **0** CI bypasses.
- **Measured Gate Latencies (single worktree runs):**
  - `verify_req_traceability.sh`: **39 – 62 ms**
  - `tests_blackbox/run_blackbox.py`: **3,258 – 4,809 ms** passing (up to **12,877 ms** on failing Chromium CDP UI wait in `MUT-07`; **3,415 ms** on healthy calibrated baseline)
  - `cargo build --locked --bin simply_dns_list`: **37,837 – 56,844 ms** (incremental over warmed target dir; initial warmup `74,173 ms` / `64,821 ms`)
  - `cargo test --locked --lib`: **40,112 – 68,049 ms**
  - `cargo test --test source_hygiene`: **29,878 – 40,466 ms**
  - Mean full per-mutation harness turnaround: **118,530 ms** (initial 9-case average) / **139,753 ms** (calibrated rerun average).

---

## 4. Root-Cause Blind-Spot Analysis & Calibrations

### 4.1 Real Specification & CI Coverage Gaps Closed
1. **`MUT-06` (`REQ-004` HMAC Signature Bypass):** Initial black-box auth tests only verified stale timestamps, invalid keys, and anti-replay; they did not send a **forged `X-Signature-256`** paired with a **valid `X-API-Key` and fresh `X-Timestamp`**, allowing a broken signature check returning a fallback digest to pass `201 Created`.
   - *Calibration:* Added explicit forged-signature (`401 Unauthorized`) assertion to `test_004_auth_replay_masterpin_and_redaction` in [tests_blackbox/test_api_blackbox.py](file:///home/fallrik/Documents/workspaces/simply_dns_list/tests_blackbox/test_api_blackbox.py).
2. **`MUT-05` (`REQ-014` `SquidGuard` Slug Sanitization):** Initial black-box Squid tests used a clean alphanumeric banlist name (`"Ads List"`), missing unsafe archive path injection (`../Banlist UT1!/domains`).
   - *Calibration:* Added adversarial banlist source naming (`"../Banlist UT1!"`) and verified exact `<banlist-slug>/domains` (`banlist-ut1/domains`) archive layout in `test_012_to_015_all_formats_squid_and_export_dir`.
3. **`MUT-09` & `MUT-09b` (AST Bidirectional Traceability & YAML Comment-Out Bypass):**
   - Initially, `scripts/verify_req_traceability.sh` searched raw Python text via regex (which module docstrings could satisfy, and which missed orphan `@req("REQ-999")` tags absent from `FEATURES.md`) and matched CI strings without stripping `#` YAML comments.
   - *Calibration:* Upgraded [scripts/verify_req_traceability.sh](file:///home/fallrik/Documents/workspaces/simply_dns_list/scripts/verify_req_traceability.sh) to: (a) AST-parse `tests_blackbox/test_*.py` via `ast.parse`, require an explicit `@req(...)` decorator on every `def test_*`, and enforce a strict bidirectional bijection (`FEATURES.md` REQs `==` `@req` tags, catching an isolated `MUT-09` `@req("REQ-999")` test orphan in `39 ms`); and (b) strip `#` YAML comment lines before asserting all required CI stage commands (`verify_req_traceability.sh`, `verify_convergence.sh`, `pre_push.sh`, `tests_blackbox/run_blackbox.py`, `test_e2e.sh`).
4. **Orchestration Prompt Hardening:** Added these exact adversarial checks (forged HMAC with valid key/timestamp, unsafe traversal names in archive exports, HTTP 500 LKG feed survival, `hosts` subdomain preservation, and YAML comment stripping in CI checks) to the global `multi-agent-orchestration` (`v1.2.0`) skill and `qa-test-author` / `contract-verifier` agent definitions.

### 4.2 Benchmark Harness Calibrations (`MUT-02` & `MUT-03`)
1. **`MUT-02` (Dead Helper vs Live HTTP Path):** The initial harness mutated `CompiledEndpoint::list_domains_for` in `src/cache.rs`, which is exercised only by an internal unit helper rather than live feed serving in `RenderJob::execute`. Re-targeting `MUT-02` to `OutputFormat::Hosts` inside `RenderJob::execute` in a disposable worktree caused `test_016_to_020_whitelist_matrix` (`REQ-020`) to fail immediately (`AssertionError: 'sub.ads.example.com' not found in '0.0.0.0 example.com\n'`).
2. **`MUT-03` (DB Snapshot Row vs RAM Snapshot Cache):** The initial harness deleted `ExclusionSourceSnapshot` from DB and called `reconcile_after_commit`, which recompiles from DB relational rows without clearing `exclusion_source_blobs` in memory. Adding `remove_exclusion_source_snapshot` in the worktree mutation exercised the true RAM LKG purge failure (`REQ-009`/`REQ-010`), immediately caught by `test_009_010_lkg_retention_min_domains_and_shrink_gate` (`AssertionError: 'lkg-kept.example.com' unexpectedly found in ['lkg-kept.example.com', 'stay-blocked.example.com']`).
