# File Map (`simply_dns_list`)

Concise map of backend modules, database layer, frontend assets, tests, CI workflows, scripts, and durable documentation.

---

## Backend (`src/`)

- `src/main.rs` — Entrypoint, startup checks (`RuntimeConfig`, `SecretCipher` canary, `MasterPin`, migrations, `DnsCache` hydration), scheduler/retention tasks, graceful shutdown.
- `src/lib.rs` — Library root (`#![warn(missing_docs)]`), `MAX_REQUEST_BODY_BYTES`, and `create_app()` Axum router assembly.
- `src/config.rs` — Environment and fail-closed Docker secret-file loading (`<VAR>_FILE` -> `/run/secrets/<var>` -> `<VAR>`, 64 KiB cap, no raw path echo), `TRUSTED_PROXIES`, `HTTP_MOUNT_PATH`, `RuntimeConfig`.
- `src/state.rs` — Shared `AppState` (DB pool, `RuntimeConfig`, `SecretCipher`, `MasterPin`, `ReplayGuard`, `DnsCache`, rate limiters).
- `src/bootstrap.rs` — Atomic no-clobber writing of generated initial Master credentials to `MASTER_BOOTSTRAP_FILE`.
- `src/crypto.rs` — `CANONICAL_V1` HMAC-SHA256 signing/verification, SHA-256 digests, constant-time comparison, `SecretCipher` (XChaCha20-Poly1305 / `v1.plain`).
- `src/credentials.rs` — Write-only sealing/redaction helpers for upstream source URLs, headers, and recoverable feed tokens.
- `src/master.rs` — `MasterPin` boot verification (`idx_api_keys_master_marker`) and tamper demotion.
- `src/middleware.rs` — `auth_middleware` (`CANONICAL_V1`, replay guard, `bound_ips`, `MasterPin`) and `security_headers_middleware` (strict CSP, `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, `Cache-Control`).
- `src/replay.rs` — Bounded single-use anti-replay signature ledger.
- `src/bound_ips.rs` & `src/dns_cache.rs` — IP/CIDR/hostname ACL matching and bounded DNS resolution cache.
- `src/db.rs` — SeaORM SQLite/PostgreSQL/MySQL connector, `SqliteConnectOptions` PRAGMAs, `SchemaManager::has_index`.
- `src/error.rs` & `src/extract.rs` — Unified JSON `AppError` responses and `StrictJson` / `StrictQuery` / `StrictPath` extractors.
- `src/timestamps.rs` — `time` `0.3` UTC RFC 3339 serde helpers (zero `chrono`).
- `src/domain.rs` & `src/idna2008.rs` & `src/idna2008_data.txt` — IDNA 2008 domain normalization, label validation, and public-suffix handling.
- `src/decompress.rs` & `src/stream_analyzer.rs` — Bounded mid-stream `.gz`, `.bz2`, `.zip`, and TAR decompression with bomb/truncation/binary guards.
- `src/parsers/` — Feed parsers: `mod.rs`, `html_guard.rs`, `line_parsers.rs`, `csv_parser.rs`, `json_parser.rs`.
- `src/cache.rs`, `src/sync.rs`, `src/retry.rs`, `src/retention.rs` — Last-Known-Good snapshot hydration, exclusion engine, SSRF-checked conditional fetcher/scheduler, backoff retries, batched log retention.
- `src/formats.rs` & `src/formats/squid.rs` — 11-format renderer (`onlydomains`, `wildcard`, `adblock`, `dnsmasq`, `rpz`, `hosts`, `unbound`, `controld`, `squid`, `squiddot`, `squidguard` TAR).
- `src/feed.rs` & `src/ratelimit.rs` — `/feed/v1/*` handlers (`ETag`, `304`, `?mode=`, `?category=`, `exceptions.txt`) and separate pre-lookup probe vs pull rate limiters.
- `src/api/` — HTTP handlers: `mod.rs`, `health.rs`, `keys.rs`, `groups.rs`, `sources.rs`, `exclusions.rs`, `endpoints.rs`, `logs_settings.rs`, `support.rs`.
- `src/entities/` — 15 SeaORM `DeriveEntityModel` tables + `mod.rs` and `prelude.rs`.
- `src/migration/` — In-repo SeaORM/SeaQuery migration runner (`runner.rs`, zero `sea-orm-migration`) and ordered schema/credential/exclusion migrations (`m20261124_000001`..`m20261202_000005`, `credential_data.rs`).

## Frontend (`static/`)

- `static/index.html`, `static/app.js`, `static/style.css`, `static/favicon.svg` — Zero-build vanilla KDE Plasma Breeze Dark SPA with pure-JS `CANONICAL_V1` signing and reverse-proxy subpath compatibility.

## Tests, Scripts & Workflows

- `tests/source_hygiene.rs` — Repository policy gate (manifest lints, zero-unwrap/panic, no raw SQL, JS AST/DOM checks, zero-ignore audit, action SHA pinning, docs index, placeholder endpoints, `ext`-only Compose).
- `tests/rbac_and_api_tests.rs`, `tests/api_integration.rs`, `tests/ingestion_resilience_tests.rs`, `tests/parser_and_formats_tests.rs`, `tests/query_plan_tests.rs`, `tests/stream_analyzer_tests.rs` — Rust integration and contract test suites.
- `tests_blackbox/` — Black-box STDD acceptance tests (`run_blackbox.py`, `cdp_helper.py`, `test_api_blackbox.py`, `test_ui_blackbox.py`).
- `scripts/` — `pre_push.sh`, `verify_convergence.sh`, `verify_req_traceability.sh`, `test_e2e.sh`, `test_dashboard.py`.
- `.githooks/pre-push` & `.cargo/audit.toml` — Git hook delegating to `scripts/pre_push.sh` and empty advisory-ignore config.
- `.github/workflows/{ci,docker-publish}.yml` & `.forgejo/workflows/{forgejo-package,update-readme-each-month}.yml` — SHA-pinned CI, container publishing, Forgejo package publishing, and monthly README update workflows.

## Documentation & Vendored Dependencies

- `README.md` & `AGENT.MD` — Canonical root documentation (2 files max).
- `docs/INDEX.md` — Role-based documentation index.
- `docs/specs/{GOALS,FEATURES}.md` — Mission, `ext`/`isolate` boundary, security invariants, and `REQ-001`..`REQ-024` Gherkin specs.
- `docs/contracts/{API_REFERENCE,RBAC_MODEL,UI_CONTRACT}.md` & `docs/contracts/SCHEMA.MD` — HTTP, RBAC, UI selector, and database contracts.
- `.agents/skills/use-dns-list/SKILL.md` — Operational skill for integrating DNS/proxy consumers.
- `vendor/sea-orm/` — Local SeaORM 2.0.4 patch excluding unused Arrow and `chrono` edges (see `vendor/sea-orm/PATCH.md`).
