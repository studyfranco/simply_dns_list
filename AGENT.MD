# Simply DNS List — AI Agent Context & Directives

See [docs/INDEX.md](docs/INDEX.md) for the role-indexed documentation map and [docs/specs/GOALS.md](docs/specs/GOALS.md)
for the mission, non-goals, security invariants, and `ext`/`isolate` network boundary. See
[use-dns-list](.agents/skills/use-dns-list/SKILL.md) for the operational agent skill.

Companion references:
- [docs/specs/FEATURES.md](docs/specs/FEATURES.md) — Observable requirements (`REQ-001`..`REQ-024`) with Gherkin scenarios.
- [docs/contracts/API_REFERENCE.md](docs/contracts/API_REFERENCE.md) — Exact HTTP routes, `CANONICAL_V1` contract, DTO payloads, and error codes.
- [docs/contracts/SCHEMA.MD](docs/contracts/SCHEMA.MD) — All 15 SeaORM tables, constraints, indexes, and SQLite PRAGMA settings.
- [docs/contracts/RBAC_MODEL.md](docs/contracts/RBAC_MODEL.md) — `MasterPin` invariants, `can_manage_sources`/`can_export` grants, and route authorization matrix.
- [docs/contracts/UI_CONTRACT.md](docs/contracts/UI_CONTRACT.md) — Stable DOM selector contract (`#id` / `[data-*]`) and viewports.
- [docs/architecture/FILE_MAP.MD](docs/architecture/FILE_MAP.MD) — Concise inventory of backend modules, frontend assets, tests, workflows, and docs.

---

## Last Update
2026-12-25

## Architecture Overview

`simply_dns_list` is a Rust/Axum (`PORT=3005`) DNS blocklist aggregator and tokenized feed
exporter backed by SeaORM (`SQLite` default, `PostgreSQL` and `MySQL` parity).

The service attaches only to `ext` to fetch upstream lists. In the planned Docker ecosystem,
`ext` provides Internet access and `isolate` houses containers without Internet access.
Isolated resolvers, proxies, and `simply_ip_sync` will reach the service through gateway
firewall `FORWARD` rules managed by `simply_fw_rules_manager`.
Compose publishes no host port. At the TLS proxy, route intended feed paths separately from
restricted dashboard and admin paths. Replace forwarding headers supplied by clients with values
from the client connection, and configure `TRUSTED_PROXIES` for the proxy peers.

1. **Ingestion & Parsing (`src/sync.rs`, `src/decompress.rs`, `src/parsers/*`, `src/domain.rs`):**
   - Remote feeds (`REMOTE_URL`) pass SSRF DNS/IP validation (`validate_feed_url`), follow up to 5
     SSRF-checked redirects (blocking HTTPS->HTTP downgrade and scoping configured request headers to the original origin),
     support `ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since` conditional GETs,
     retry transient errors with bounded backoff and `Retry-After`, stream-cap payloads
     (`MAX_DECOMPRESSED_BYTES`), and read `.gz`, `.bz2`, `.zip`, and TAR archives.
   - `html_guard::reject_if_html` rejects HTML/XML error and anti-bot challenge pages before parsing.
   - `parsers::parse_feed` supports 12 modes: `AUTO`, `DOMAINS`, `WILDCARD`, `HOSTS`, `ADBLOCK`,
     `DNSMASQ`, `RPZ`, `UNBOUND`, `URLS`, `CSV`, `JSON`, and `CONTROLD`.
   - `domain::normalize_domain` performs IDNA/punycode normalization, strips trailing dots, and
     validates RFC-compliant DNS labels while rejecting IPs, CIDRs, and invalid hostnames.
2. **Last-Known-Good Persistence & Startup Hydration (`src/cache.rs`, `src/sync.rs`):**
   - Valid parses compress into `source_snapshots` (`*.domain\n` + `domain\n` gzipped blob +
     content SHA-256) and `exclusion_snapshots`.
   - On startup (`src/main.rs`), `DnsCache::hydrate_from_db` loads all persisted snapshots and
     compiles active endpoints into RAM before `TcpListener::bind` and before `/ready` reports
     `200 OK`.
   - Empty remote feeds fail by default. Failed fetches and sudden drops retain the last accepted
     snapshot. Sources can set an absolute post-PSL floor with `min_domains` and can be held
     explicitly through their parser config.
3. **Exclusion Engine & 11-Format Renderer (`src/cache.rs`, `src/formats.rs`, `src/feed.rs`):**
   - Each `export_endpoints` row combines its linked `list_groups` (active groups and active
     sources only), subtracts global (`is_global = true`) and attached `exclusion_groups`
     (respecting `match_subdomains` on manual `exclusion_entries` and exact or wildcard entries in remote
     allowlists), keeps explicit children in plain exports when `dedupe_subdomains_on_plain = false`,
     folds them for recursive formats, emits native exceptions where supported, and lazily renders and
     caches all 11 formats: `onlydomains`, `wildcard`, `adblock`, `dnsmasq`, `rpz`, `hosts`,
     `unbound`, `controld`, `squid`, `squiddot`, and `squidguard`.
4. **RBAC & Auth (`src/middleware.rs`, `src/master.rs`, `src/api/*`, `src/ratelimit.rs`):**
   - `/api/*`: `CANONICAL_V1` HMAC-SHA256 (`OriginalUri`, `±300s` default window, single-use
     replay guard, `bound_ips` ACL, `MasterPin` tamper verification). Verified signatures stay
     consumed after handler failures. Commit configuration writes and their audit rows together.
   - Two-tier keys: sole pinned `Master` key vs `Daughter` keys scoped via `api_key_permissions`
     (`can_manage_sources`, `can_export`) and endpoint ownership (`owner_key_id`). Scope resource
     lookups to these grants so missing and inaccessible IDs produce the same Daughter denial.
   - `/feed/v1/*`: unauthenticated URL-secret routes guarded by `is_active`, `bound_ips`, real-time
     owner permission re-verification, `ETag` (`304 Not Modified`), and bounded sliding-window rate
     limiting. Reserve probe capacity before DB access. Track invalid probes per client IP and
     valid pulls per `(client_ip, endpoint_id, format)` in separate stores. Feed successes carry
     `private, no-cache`. Feed errors and the signed API carry `no-store`.
   - Generated Master credentials go to a private bootstrap file. Use production encryption for
     persisted credentials. Feed lookups use a token digest, and source DTOs expose presence flags
     for write-only URLs and headers. Trace route templates without request targets or query values.

---

## Directory Layout

- `src/lib.rs` — `#![warn(missing_docs)]` and `create_app` Axum router.
- `src/main.rs` — Startup sequence (migrations, `SecretCipher` canary, Master bootstrap, `MasterPin`,
  `DnsCache` hydration, scheduler + retention workers, graceful shutdown).
- `src/api/` — HTTP handlers (`health`, `keys`, `groups`, `sources`, `exclusions`, `endpoints`,
  `logs_settings`, `support`).
- `src/entities/` — SeaORM `DeriveEntityModel` structs (`15` tables + `prelude.rs`).
- `src/migration/` — In-repo SeaORM migration runner (`runner.rs`, zero `sea-orm-migration`) and
  versioned schema, credential, and exclusion migrations.
- `src/parsers/` — `mod.rs`, `html_guard.rs`, `line_parsers.rs`, `csv_parser.rs`, `json_parser.rs`.
- `src/cache.rs`, `src/dns_cache.rs`, `src/domain.rs`, `src/decompress.rs`, `src/formats.rs`,
  `src/feed.rs`, `src/sync.rs`, `src/ratelimit.rs`, `src/retention.rs`, `src/retry.rs`.
- `src/config.rs`, `src/crypto.rs`, `src/db.rs`, `src/bound_ips.rs`, `src/error.rs`,
  `src/extract.rs`, `src/master.rs`, `src/middleware.rs`, `src/replay.rs`, `src/state.rs`,
  `src/timestamps.rs`.
- `static/` — Zero-build vanilla SPA (`index.html`, `app.js`, `style.css`, `favicon.svg`).
- `tests/` — Integration suite (`api_integration.rs`) and repository charter gate (`source_hygiene.rs`).
- `scripts/pre_push.sh`, `.githooks/pre-push`, `.cargo/audit.toml`, `.github/workflows/*`,
  `.forgejo/workflows/update-readme-each-month.yml`.

---

## Mandatory Engineering, Clippy, DB, UX, Audit & Hygiene Rules

- **Cargo & Rust `1.100.0` Clippy Parity:**
  - `Cargo.toml` sets `edition = "2024"` (no `rust-version`), `unsafe_code = "forbid"`, and
    `clippy.all` (`priority = -2`, `warn`) + `clippy.pedantic` (`priority = -1`, `warn`) with zero
    `= "allow"` entries.
  - Zero `#[allow(...)]` or `#![allow(...)]` in `src/` or `tests/` (the sole permitted lint
    suppression is `#[expect(clippy::struct_excessive_bools, reason = "SeaORM DeriveEntityModel requires flat 1:1 fields for SQL BOOLEAN columns")]`
    on `src/entities/*.rs` `Model` structs with `>= 4` booleans).
  - Zero `#[ignore]` attributes anywhere in `src/` or `tests/`.
  - Avoid Rust `1.100.0` Clippy pedantic/style pitfalls: prefer `.map_or_default(...)` /
    `.map_or_else(...)` over `.map(...).unwrap_or_default()` / `.map(...).unwrap_or_else(...)`,
    avoid grouped wildcard imports (`use ...::{..., *}`), avoid `assert!(x.is_empty())` /
    `assert!(!x.is_empty())` when `assert_eq!(x, ...)` applies, and avoid redundant `#[must_use]`
    on types/methods returning `Result` or `Self` that already trigger `double_must_use`.
- **Zero-Panic & Test Placement:**
  - Zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()`, or `unsafe`
    in non-test `src/` code.
  - Inline unit tests live strictly inside bottom-of-file `#[cfg(test)] mod tests { ... }`.
- **100% SeaORM & `time` `0.3`:**
  - Zero raw SQL in `src/` or `src/migration/` (only `"SELECT 1"` is permitted if ever needed in
    `src/db.rs`). Check indexes via `SchemaManager::has_index` (`sea-schema`), configure SQLite
    PRAGMAs via `SqliteConnectOptions`, and use `.text()` for variable-length/sealed/URL/ACL
    columns. Use typed `LONGTEXT` columns on MySQL where the signed request limit exceeds `TEXT`.
  - Use `time` `0.3` UTC exclusively (`OffsetDateTime::now_utc()` / `PrimitiveDateTime` +
    `crate::timestamps`). `chrono-tz`, `sea-orm-migration`, `tokio-cron-scheduler`, and
    `time/local-offset` are strictly forbidden in `Cargo.toml` and `Cargo.lock`. `chrono` and
    `arrow*` appear in `Cargo.lock` solely as uncompiled weak optional edges from `sea-orm 2.0.4`
    (`cargo#10801`); `cargo tree --target all -i chrono` and `cargo tree -i arrow` must remain
    empty, and direct `chrono::` imports in `src/`/`tests/` are forbidden.
- **Vanilla WebUI (`static/`):**
  - Strictly vanilla HTML5 + CSS3 + ES/Browser JS (zero CDN assets, zero `fetch('/...')`,
    independent `requestBase()` and `signingBase` with `#login-api-base` override, KDE Plasma
    Breeze Dark `:root` tokens, `.container` `max-width: min(2400px, 96vw)`, no `transform` on
    `.container` / `.container.hidden`).
- **Scoped Audit & Placeholder-Only Policy:**
  - Zero `.cargo/audit.toml` ignores and zero `--ignore RUSTSEC-` flags across
    `.github/workflows/*`, `.forgejo/workflows/*`, `scripts/*.sh`, and `.githooks/*`, except the
    single unmaintained advisory `--ignore RUSTSEC-2026-0543` (`cargo#10801` / `sea-orm 2.0.4`
    weak edge, uncompiled) paired with the strict `cargo tree` checks above.
  - First-party source, tests, docs, skills, Compose files, scripts, and static assets use RFC 2606
    domains and RFC 5737 / RFC 3849 addresses. Loopback is reserved for local execution and
    fixtures. Keep protocol constants and parser boundary cases explicit.

---

## Local Hooks & Verification Commands

Enable the repository pre-push hook once per clone:

```sh
git config core.hooksPath .githooks
```

The Git hook, CI, Docker publishing and E2E share `scripts/pre_push.sh`.

```sh
./scripts/pre_push.sh
./scripts/verify_convergence.sh
./scripts/test_e2e.sh
```

Convergence verifies manifest and lockfile policy, tooling delegation, the release build,
Forgejo idempotence, placeholder hygiene, and named API, feed, storage and retention tests.
It compares available sibling checkouts by revision and working-tree state. Set
`CONVERGENCE_REQUIRED_PEERS` to require specific peers. E2E runs Chromium at both charter
viewports through stripping and preserving proxies. CI adds live PostgreSQL and MySQL tests.
Run a single active daemon per database and stop it before upgrading the schema.

Individual checks:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --test source_hygiene
cargo test
cargo audit --deny warnings
# When scripts/test_e2e.sh is present:
bash -n scripts/test_e2e.sh
```
