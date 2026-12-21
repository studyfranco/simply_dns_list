# `simply_dns_list` — Functional Specification (`FEATURES.md`)

Observable functional requirements (`REQ-001`..`REQ-024`) with Gherkin scenarios. Non-negotiable security and platform invariants are defined in [GOALS.md](GOALS.md); HTTP routes and DTOs are in [API_REFERENCE.md](../contracts/API_REFERENCE.md).

---

## 1. Architecture & Security (`REQ-001`..`REQ-005`)

### REQ-001 — Health & Readiness Probes After Cold DB Hydration
- **Given** the daemon is starting and has not yet completed database migrations and snapshot hydration
- **When** a client requests `GET /health` (or `/healthz`) and `GET /ready` (or `/readyz`)
- **Then** `/health` returns `200 OK` (`{"status":"ok","service":"simply_dns_list"}`) and `/ready` returns `503 Service Unavailable` until startup hydration completes, after which `/ready` returns `200 OK` (`{"status":"ready","hydrated":true}`).

### REQ-002 — SSRF Prevention & Bounded Redirect Validation
- **Given** a remote blocklist or allowlist URL (including redirect targets)
- **When** the daemon validates and fetches the URL (without test-only private target opt-in)
- **Then** only `http`/`https` schemes without URL userinfo are allowed, DNS is resolved before connecting to block loopback/RFC 1918/link-local/CGNAT/documentation/multicast/reserved IPs, at most 5 redirects are followed, HTTPS-to-HTTP downgrades are rejected, and custom headers/User-Agent are stripped on cross-origin redirects.

### REQ-003 — Bounded Streaming Inspection & Early Abort
- **Given** an upstream HTTP response or archive (`.gz`, `.bz2`, `.zip`, `.tar`)
- **When** the daemon streams and decompresses the payload
- **Then** it aborts early if decompressed bytes exceed `MAX_DECOMPRESSED_BYTES` (default 64 MiB), rejects HTML/anti-bot challenge pages, rejects `.xz`/`.zst` archives, rejects symlinks and Zip-Slip path traversals, and rejects deflated ZIP members expanding beyond 200x compressed size above 64 KiB.

### REQ-004 — `CANONICAL_V1` HMAC Auth, Anti-Replay & Sealed Credentials
- **Given** any `/api/*` request with `X-API-Key`, `X-Timestamp`, and `X-Signature-256`
- **When** the daemon verifies `HMAC-SHA256(METHOD\nORIGINAL_URI\nTIMESTAMP\nRAW_BODY)`
- **Then** timestamps outside `±SIGNATURE_MAX_AGE_SECONDS` (default 300s) or bodies over 8 MiB are rejected, verified signatures are consumed single-use across the replay window even if the handler returns `5xx`, exactly one active Master key is pinned, and per-key secrets, feed tokens, and upstream credentials are sealed at rest with `XChaCha20-Poly1305`.
- **Given** an authenticated key (or Master managing Daughter keys) owning zero or more export endpoints
- **When** the caller reads key metadata (`GET /api/auth/me`, `GET /api/keys`, `PUT /api/keys/{id}`, `PATCH /api/keys/{id}`) or mints/rotates a key (`POST /api/keys`, `POST /api/keys/{id}/rotate`)
- **Then** every returned key metadata record reports the exact `owned_endpoint_count` matching that key's current export endpoints; metadata read and update endpoints never return `api_key` or `signing_secret`, whereas mint and rotate endpoints return only the newly minted one-time credentials for the target key without exposing stored or other keys' secrets, and non-Master access to `/api/keys*` is rejected with `403 Forbidden`.

### REQ-005 — Daughter RBAC Scoping, `bound_ips` ACLs & Trusted-Proxy Client IP Resolution
- **Given** a Daughter API key with per-group `can_manage_sources` / `can_export` grants and optional `bound_ips`
- **When** the Daughter calls `/api/*` or a client pulls `/feed/v1/{token}/*`
- **Then** requests from non-matching client IPs receive `403 Forbidden`, Daughter requests targeting ungranted or non-existent group/source/endpoint IDs return `403 Forbidden` before `404` existence checks, and Master-only routes (`/api/keys*`, `/api/settings`, `/api/audit-logs`) reject Daughter keys with `403 Forbidden`.
- **Given** an incoming `/api/*` or `/feed/v1/{token}/*` request arriving from a peer IP with optional `X-Forwarded-For` and `X-Real-IP` headers and configured `TRUSTED_PROXIES`
- **When** the daemon resolves the effective client IP for `bound_ips` ACLs, rate limiting, and audit logs
- **Then** untrusted peer connections ignore all forwarding headers and resolve to the normalized peer IP; trusted proxy connections evaluate concatenated `X-Forwarded-For` header values right-to-left and select the first valid non-trusted IP, failing closed out of `X-Forwarded-For` immediately if any non-empty hop encountered during right-to-left traversal is unparseable (or when `X-Forwarded-For` is absent, empty, or contains only trusted hops), falling back to `X-Real-IP` only when a single consistent valid non-trusted IP is provided (rejecting unparseable, trusted-proxy, or conflicting multiple `X-Real-IP` headers), and finally falling back to the normalized peer IP.

---

## 2. Ingestion & Normalization (`REQ-006`..`REQ-008`)

### REQ-006 — `AUTO` + 11 Explicit Parser Modes
- **Given** a remote or manual feed in any supported syntax
- **When** parsed with `AUTO` or an explicit `parser_mode` (`DOMAINS`, `WILDCARD`, `HOSTS`, `ADBLOCK`, `DNSMASQ`, `RPZ`, `UNBOUND`, `URLS`, `CSV`, `JSON`/`JSONL`, `CONTROLD`)
- **Then** domains are extracted according to the format rules: `CSV` supports `column`/`column_index`/`has_header` and ignores metadata reference columns such as `phish_detail_url`, `JSON`/`JSONL` extracts `field`/`json_path`, and `CONTROLD` retains only active block rules (`do == 0` and `status != 0`).

### REQ-007 — IDNA2008 Punycode, RFC 1035 Validation & Dry-Run Diagnostics
- **Given** candidate domain strings submitted to `POST /api/sources/test-fetch` or source ingestion
- **When** the parser normalizes and filters candidates
- **Then** internationalized labels convert to lowercase IDNA2008 Punycode, invalid RFC 1035 labels, IP literals, reserved local names, and protected ICANN/configured public suffixes are excluded, and `test-fetch` returns counts, samples (up to 50), and `skip_breakdown` (`ip_literals`, `reserved_local`, `scoped_adblock`, `inactive_controld`, `malformed`, `duplicates`, `protected_suffixes`).

### REQ-008 — UT1 TAR Archive Ingestion & Metadata Skipping
- **Given** a plain, `.gz`, or `.bz2` TAR archive upstream feed (up to 2048 entries)
- **When** the daemon inspects and extracts domain files (optionally filtered by `tar_member` or `archive_path_prefix`)
- **Then** archive safety checks run before extraction and descriptive files named `usage`, `readme`, `license`, `copyright`, or `categories` (any extension) as well as `.pdf`, `.doc`, and `.docx` members are skipped case-insensitively.

---

## 3. Resilience & Snapshots (`REQ-009`..`REQ-011`)

### REQ-009 — Last-Known-Good (LKG) Snapshot Retention on Upstream Failure
- **Given** a banlist source with an existing `source_snapshots` row or an exclusion source with an existing `exclusion_source_snapshots` / `exclusion_snapshots` row
- **When** a refresh encounters HTTP `5xx`, network timeout, corrupt archive, HTML challenge page, or unexpected empty payload
- **Then** the previous LKG snapshot remains active in DB and memory, and `sync_logs` records `DEGRADED` or `FAILED` with diagnostic `error_message`.

### REQ-010 — Configurable `min_domains` & Shrink (`HELD`) Gate
- **Given** a banlist source with `parser_config_json` specifying `"min_domains": N` or a prior snapshot with `>= 10` domains
- **When** a refresh yields fewer than `N` valid domains (even if `allow_empty` or `allow_shrink` is true) or drops below 10% (or `min_domain_ratio`) without `allow_shrink`
- **Then** the refresh is rejected (`FAILED` or `HELD`) and the previous LKG snapshot is preserved intact.

### REQ-011 — Cold-Boot DB Snapshot Hydration
- **Given** persisted `source_snapshots`, `exclusion_snapshots`, and `exclusion_source_snapshots` in SQLite, PostgreSQL, or MySQL
- **When** the daemon restarts with upstream sources unreachable
- **Then** all active snapshots are hydrated from the database into memory before `/ready` returns `200 OK` and `/feed/v1/*` serves immediately with zero upstream network wait.

---

## 4. Output Formats & Squid (`REQ-012`..`REQ-015`)

### REQ-012 — 8 Standard DNS Output Formats
- **Given** an active export endpoint linked to active source groups
- **When** a client fetches `/feed/v1/{token}/{format}/list.{ext}` (or `/{format}.{ext}`) for `onlydomains`, `wildcard`, `adblock`, `dnsmasq`, `rpz`, `hosts`, `unbound`, or `controld`
- **Then** the response returns the format-specific syntax, `Content-Type` (`application/json; charset=utf-8` for `controld`, `text/plain; charset=utf-8` for others), and `X-DNS-Domains-Count`, returning `404` on extension mismatches after `403` access checks.

### REQ-013 — OPNsense `squid` & `squiddot` ACL Formats
- **Given** an active export endpoint requested as `squid` or `squiddot`
- **When** a client fetches `/feed/v1/{token}/squid/list.acl` (or `.domains`) or `/feed/v1/{token}/squiddot/list.acl`, optionally with `?category=<name>` (or comma-separated list, e.g. `?category=UT1.cat-game` or `?category=ut1.cat-game,ut1.cat-ads`)
- **Then** `squid` emits bare domains (or leading-dot with `?leading_dot=true`), `squiddot` always prefixes `.domain` and rejects `?leading_dot=false` with `400 Bad Request`, `?category=` filters case-insensitively to the matching category key(s) (returning `404 Not Found` if none match, and `400 Bad Request` on non-Squid formats or `exceptions.txt`), non-ACL extensions (`.txt`, `.pdf`, `.doc`, `.docx`) return `404`, and responses include `Content-Disposition: inline; filename="<safe-slug>.acl"`.

### REQ-014 — `squidguard` Category Archive
- **Given** an active export endpoint linked to active banlist sources (including multi-category TAR archives such as UT1)
- **When** a client fetches `/feed/v1/{token}/squidguard/list.tar.gz` (optionally with `?category=<name>`)
- **Then** the response returns `application/gzip` and `Content-Disposition: attachment; filename="<safe-slug>.tar.gz"` containing a POSIX USTAR `.tar.gz` archive with `<banlist-slug>/domains` for single-file/single-category sources and `<banlist-slug>.<category-slug>/domains` (lowercase ASCII, e.g. `ut1.cat-game/domains`) for multi-category TAR archives (disambiguated on collision, fallback `blocklist/domains`), filtered case-insensitively when `?category=` is provided (`404 Not Found` if none match), and zero `usage`, `README`, `LICENSE`, or `CATEGORIES` files.

### REQ-015 — Squid Normalization, Subdomain Compression & Atomic `EXPORT_DIR`
- **Given** domains compiled for `squid`, `squiddot`, or `squidguard` and optional `EXPORT_DIR` configuration
- **When** Squid outputs are compiled and published
- **Then** entries are LF-separated lowercase Punycode FQDNs (no `#`, IPs, or CRLF), ordered in reverse-label order with ancestor-covering subdomain compression applied after exclusions, and when `EXPORT_DIR` is set, active Squid-family default endpoints are atomically written as `<endpoint-slug>.acl` or `<endpoint-slug>.tar.gz` with owner-only permissions.

---

## 5. Symmetric Whitelist Engine (`REQ-016`..`REQ-020`)

### REQ-016 — Multi-Source Exclusions, Manual Entries & N:M Group Linking
- **Given** global or endpoint-linked `exclusion_groups` containing manual `exclusion_entries` (`match_subdomains`/`is_wildcard` + `comment`), legacy `source_url`, and child `exclusion_sources`
- **When** an endpoint is compiled
- **Then** all active global and linked exclusion groups' manual entries and LKG remote snapshots are unioned before rendering output formats.
- **Given** an existing exclusion group updated via `PUT /api/exclusions/{id}`
- **When** the request supplies or omits `refresh_interval_seconds`
- **Then** when a legacy `source_url` or active child `exclusion_sources` exist, `refresh_interval_seconds < 60` (including `0`) is rejected fail-closed with `400 Bad Request`, omitting `refresh_interval_seconds` preserves the existing schedule (or defaults to `3600` when unset or zero), and supplying an interval `>= 60` succeeds (`200 OK`); when neither a legacy `source_url` nor active child `exclusion_sources` exist, non-zero intervals `< 60` are rejected with `400 Bad Request`, omitting preserves the existing value, an interval `>= 60` succeeds, and `0` clears the scheduled interval.

### REQ-017 — Wildcard vs Bare Apex Exclusion Scope
- **Given** a blocked domain `ads.example.com` and subdomain `sub.ads.example.com`
- **When** a remote allowlist or manual entry specifies `*.ads.example.com` (or `match_subdomains=true`) versus bare `ads.example.com` (remote apex-only)
- **Then** `*.ads.example.com` purges both the apex and its entire subtree across all formats, whereas apex-only `ads.example.com` removes only the apex while preserving non-excluded descendants unless covered by a zone-scoped native bypass.

### REQ-018 — Cas A Native Bypasses Under Retained Recursive Blocks
- **Given** a recursive block on `example.com` and an excluded child `safe.example.com`
- **When** rendered as `adblock`, `unbound`, `dnsmasq`, `rpz`, or `controld`
- **Then** the parent block is retained and a native bypass is emitted: `@@||safe.example.com^` (`adblock`), `local-zone: "safe.example.com." transparent` (`unbound`), `server=/safe.example.com/#` (`dnsmasq`), `safe.example.com CNAME rpz-passthru.` (`rpz`), or `{"PK":"safe.example.com","action":{"do":1,"status":1}}` (`controld`).

### REQ-019 — Cas B Companion `exceptions.txt` for `onlydomains` & `wildcard`
- **Given** an endpoint with a blocked parent `example.com` and excluded child `safe.example.com`
- **When** a client fetches `list.txt` and `exceptions.txt` for `onlydomains` or `wildcard`
- **Then** `list.txt` retains the blocked parent (`example.com` or `*.example.com`) and `exceptions.txt` emits `safe.example.com`; requesting `exceptions.txt` for unsupported formats returns `404` (after `403` ACL checks), and passing `?mode=` or `?leading_dot=` on `exceptions.txt` returns `400`.

### REQ-020 — Cas C `?mode=standalone` & `hosts` Subdomain Retention
- **Given** a blocked parent `example.com` with excluded child `safe.example.com` and non-excluded sibling `ads.example.com`
- **When** fetched with `?mode=standalone` on `onlydomains` or `wildcard`, or rendered as `hosts` with `dedupe_subdomains_on_plain=true`
- **Then** `onlydomains?mode=standalone` omits `example.com` while keeping `ads.example.com`, `wildcard?mode=standalone` drops `*.example.com` and retains bare apex `example.com` plus `ads.example.com`, invalid `?mode=` or unsupported formats return `400`, and `hosts` always preserves explicit non-excluded subdomains.

---

## 6. Event-Driven Cache & Conditional HTTP (`REQ-021`..`REQ-022`)

### REQ-021 — Event-Driven Revision & Lazy Render Invalidation
- **Given** a cached endpoint feed with an established `ETag` and `Last-Modified`
- **When** an admin mutation or sync changes linked blocklists/exclusions vs when a sync results in `NOT_MODIFIED` or unchanged content
- **Then** content changes immediately bump the endpoint revision and invalidate cached renders, while no-change syncs preserve the existing `ETag` and `Last-Modified`.

### REQ-022 — Conditional HTTP (`304`), Cache Headers & Pre-Compressed Gzip
- **Given** a client pulling `/feed/v1/{token}/*` with `If-None-Match`, `If-Modified-Since`, and `Accept-Encoding`
- **When** the endpoint evaluates validators and encoding preferences
- **Then** responses include `ETag`, RFC 7231 `Last-Modified`, `Cache-Control: private, no-cache`, and `Vary: Accept-Encoding`, return `304 Not Modified` (`If-None-Match` taking precedence over `If-Modified-Since`) with an empty body when fresh, and serve pre-compressed RAM `gzip` (`Content-Encoding: gzip`) unless `gzip;q=0` or `squidguard`.

---

## 7. WebUI (`REQ-023`..`REQ-024`)

### REQ-023 — Dashboard Authentication, Subpath Support, Groups, Sources & Exclusions
- **Given** an administrator opening the WebUI directly or behind a stripping/preserving reverse proxy
- **When** signing in with `CANONICAL_V1` credentials (and optional `API Base Path Override`) and managing Source Groups, Banlist Sources (including dry-run `Test URL` skip breakdown), and Exclusion Groups (including `exclusion_sources` and manual entries)
- **Then** requests are signed in-browser, Master-only tabs (`API Keys`, `Audit Logs`) are hidden for Daughter keys, and all CRUD/refresh/test actions reflect live server state with inline error banners on failure.
- **Given** an exclusion group that has a legacy remote URL or one or more child remote exclusion sources (active or inactive), even if its stored refresh interval was previously unset or zero
- **When** an administrator opens and saves the exclusion group edit dialog without setting a legacy URL
- **Then** the editor preserves its valid refresh interval (`>= 60` seconds) or defaults to `3600` seconds when previously unset/zero, and saving updates the group cleanly without submitting a zero refresh interval.
- **Given** any open dashboard dialog, including the remote exclusion source dialog
- **When** the administrator triggers global modal dismissal (such as pressing `Escape` or clicking the backdrop overlay)
- **Then** all open dialogs—including the remote exclusion source dialog—close cleanly without issuing any state-changing API requests.
- **Given** an authenticated dashboard session inspecting Sources and Exclusions views
- **When** assistive technologies or accessibility audits inspect the filter and modal form controls mapped in `docs/contracts/UI_CONTRACT.md` (manual exclusion-entry filter, source dry-run view selector, and exclusion refresh-interval control)
- **Then** every interactive control exposes a non-empty accessible name while preserving all contracted UI selectors.

### REQ-024 — Export Endpoints, Preview, Logs, Keys & Browser Parity
- **Given** an authenticated session at desktop (`2200x1100`) and mobile (`390x844`) viewports
- **When** creating/previewing Export Endpoints across all 11 formats (including Cas B `exceptions.txt`, Cas C `?mode=standalone`, and SquidGuard `ListSource` notes), filtering Sync/Audit Logs, or managing/minting/reassigning API Keys
- **Then** all tables, modals, and secret-reveal fields fit without horizontal page overflow (`scrollWidth <= innerWidth`), clipboard copy works, every filter and modal selection control across Export Preview, Sync Logs, and Audit Logs (mapped in `docs/contracts/UI_CONTRACT.md`) exposes a non-empty accessible name with all contracted selectors preserved, and `0` uncaught JS, console, or CSP errors occur.
