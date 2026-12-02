# `simply_dns_list` — Database Schema & SeaORM Specifications

Last Update: 2026-12-02

All persistence in `simply_dns_list` is implemented 100% through **SeaORM `2.x`** and the
in-repo SeaORM/SeaQuery migration runner (`src/migration/runner.rs`), providing identical schema semantics across
**SQLite** (default), **PostgreSQL**, and **MySQL**.

- **Zero raw SQL:** Only pure SeaORM / SeaQuery builders are used across `src/` and
  `src/migration/`. Index probes use `SchemaManager::has_index` (`sea-schema`).
- Variable-length fields use `TEXT`. MySQL uses `LONGTEXT` for inline source bodies, source
  parser settings and the upstream and feed credential envelopes so the 8 MiB signed request
  limit also works on MySQL. Snapshot payloads store raw Gzip binary bytes (`Vec<u8>`, zero Base64)
  using `BLOB` on SQLite, `BYTEA` on PostgreSQL, and `LONGBLOB` on MySQL/MariaDB.
- The forward credential migration renames `export_endpoints.token_secret`, adds credential
  columns, and widens MySQL storage. Startup then converts legacy values in a transaction before
  serving traffic. Token URLs survive the upgrade. With `DNS_LIST_ENCRYPTION_KEY` set, startup
  reseals development envelopes. Stop the old daemon before migrating a database.
- **UTC Timestamps:** All `date_time` columns store UTC `time::PrimitiveDateTime` values and
  serialize on HTTP boundaries via `crate::timestamps` in RFC 3339 UTC (`...Z`).
- **SQLite Connection & PRAGMA Settings (`src/db.rs`):**
  - `SQLITE_MAX_CONNECTIONS = 1` (single writer pool)
  - `SQLITE_BUSY_TIMEOUT_MS = 5000`
  - `SqliteConnectOptions`: `create_if_missing(true)`, `foreign_keys(true)`,
    `journal_mode(Wal)`, `synchronous(Normal)`, `temp_store = MEMORY`,
    `mmap_size = 268435456`, `cache_size = -64000`, `analysis_limit(1000)`,
    `optimize_on_close(true, Some(1000))`.

---

## Tables Summary (15 Application Tables + `seaql_migrations`)

1. `api_keys`
2. `list_groups`
3. `api_key_permissions`
4. `list_sources`
5. `source_snapshots`
6. `exclusion_groups`
7. `exclusion_snapshots`
8. `exclusion_entries`
9. `export_endpoints`
10. `export_endpoint_groups`
11. `export_endpoint_exclusions`
12. `sync_logs`
13. `audit_logs`
14. `exclusion_sources`
15. `exclusion_source_snapshots`
*(Plus `seaql_migrations` (`version`, `applied_at`) managed by `src/migration/runner.rs`.)*

---

## Table Specifications

### 1. `api_keys`
Administrative Master and Daughter API keys.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Key UUID |
| `name` | `String` | `NOT NULL` | Display label |
| `prefix` | `String` | `NOT NULL` | First 8 chars of bearer key |
| `key_hash` | `String` | `NOT NULL`, `UNIQUE` | SHA-256 hex digest of bearer key |
| `signing_secret_encrypted` | `Text` | `NOT NULL` | `v1.xchacha20poly1305.<nonce>.<ct>` or `v1.plain.<hex>` |
| `bound_ips` | `Text` | `NULL` | Comma-separated IP/CIDR/hostname ACL |
| `is_master` | `Boolean` | `NOT NULL`, `DEFAULT false` | True only for bootstrap Master key |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT true` | Controls `/api/*` and owned `/feed/v1/*` access |
| `parent_key_id` | `UUID` | `NULL` | Creating key UUID |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |
| `updated_at` | `DateTime` | `NOT NULL` | UTC timestamp |
| `master_marker` | `Integer` | `GENERATED ALWAYS AS (CASE WHEN is_master THEN 1 ELSE NULL END) VIRTUAL/STORED`, `UNIQUE` (`idx_api_keys_master_marker`) | Enforces at most one `is_master = true` row (`STORED` on Postgres, `VIRTUAL` on SQLite/MySQL); omitted from `api_key::Model` |

### 2. `list_groups`
Logical blocklist collections with independent refresh schedules and cached domain counts.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Group UUID |
| `name` | `String` | `NOT NULL`, `UNIQUE` | Unique group name |
| `description` | `Text` | `NULL` | Optional description |
| `refresh_interval_seconds` | `Integer` | `NOT NULL`, `DEFAULT 3600` | Scheduler cadence (`>= 60` via API) |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT true` | Included in scheduler & endpoints |
| `last_refreshed_at` | `DateTime` | `NULL` | Last sync completion UTC timestamp |
| `next_refresh_at` | `DateTime` | `NULL` | Next scheduled sync UTC timestamp |
| `cached_exact_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active exact domain count |
| `cached_wildcard_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active wildcard domain count |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |
| `updated_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Index: `idx_list_groups_active_next_refresh (is_active, next_refresh_at)`.

### 3. `api_key_permissions`
Per-group RBAC grants for Daughter API keys.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Grant UUID |
| `api_key_id` | `UUID` | `NOT NULL`, `FK -> api_keys.id ON DELETE CASCADE` | `fk_akp_api_key` |
| `list_group_id` | `UUID` | `NOT NULL`, `FK -> list_groups.id ON DELETE CASCADE` | `fk_akp_list_group` |
| `can_manage_sources` | `Boolean` | `NOT NULL`, `DEFAULT false` | CRUD + refresh sources in group |
| `can_export` | `Boolean` | `NOT NULL`, `DEFAULT true` | Link group to owned export endpoints |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Unique index: `idx_api_key_permissions_unique (api_key_id, list_group_id)`.

### 4. `list_sources`
Remote URL feeds or inline manual lists belonging to a `list_groups` row.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Source UUID |
| `group_id` | `UUID` | `NOT NULL`, `FK -> list_groups.id ON DELETE CASCADE` | `fk_list_sources_group` |
| `name` | `String` | `NOT NULL` | Unique within `group_id` |
| `source_kind` | `String` | `NOT NULL` | `"REMOTE_URL"` or `"MANUAL"` |
| `source_url` | `Text` / `LONGTEXT` | `NULL` | Write-only envelope containing the complete remote URL |
| `outbound_origin_digest` | `Text` / `LONGTEXT` | `NULL` | SHA-256 hex digest of scheme, hostname and effective port |
| `outbound_headers_sealed` | `Text` / `LONGTEXT` | `NULL` | Write-only envelope containing custom headers and any legacy `user_agent` parser setting |
| `manual_content` | `Text` / `LONGTEXT` | `NULL` | Inline list body |
| `parser_mode` | `String` | `NOT NULL`, `DEFAULT 'AUTO'` | `AUTO`, `DOMAINS`, `WILDCARD`, `HOSTS`, `ADBLOCK`, `DNSMASQ`, `RPZ`, `UNBOUND`, `URLS`, `CSV`, `JSON`, `CONTROLD` |
| `parser_config_json` | `Text` / `LONGTEXT` | `NULL` | Optional JSON parser settings without outbound header settings |
| `user_agent` | `Text` / `LONGTEXT` | `NULL` | Write-only envelope containing the optional dedicated `User-Agent` |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT true` | Contributes to compiled endpoints |
| `etag` | `Text` | `NULL` | Conditional GET `ETag` |
| `last_modified` | `Text` | `NULL` | Conditional GET `Last-Modified` |
| `last_status` | `String` | `NULL` | `SUCCESS`, `NOT_MODIFIED`, `HELD`, `DEGRADED`, `FAILED` |
| `last_error` | `Text` | `NULL` | Latest diagnostic error |
| `last_detected_format` | `String` | `NULL` | Detected or explicit parser format |
| `last_exact_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active exact count |
| `last_wildcard_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active wildcard count |
| `last_skipped_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Skipped lines from latest parse |
| `last_synced_at` | `DateTime` | `NULL` | Latest sync attempt UTC timestamp |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |
| `updated_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Unique index: `idx_list_sources_group_name (group_id, name)`.

### 5. `source_snapshots`
Isolated 1:1 gzipped Last-Known-Good domain blobs for `list_sources`.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `source_id` | `UUID` | `PRIMARY KEY`, `FK -> list_sources.id ON DELETE CASCADE` | `fk_source_snapshots_source` |
| `exact_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Exact domain count |
| `wildcard_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Wildcard domain count |
| `snapshot_gzip` | `BLOB` / `BYTEA` / `LONGBLOB` | `NOT NULL` | Raw Gzip binary bytes (`Vec<u8>`, no Base64) of canonical `*.domain\n` + `domain\n` lines |
| `content_sha256` | `Text` | `NOT NULL` | SHA-256 hex digest of canonical uncompressed text |
| `captured_at` | `DateTime` | `NOT NULL` | UTC timestamp |

### 6. `exclusion_groups`
Global or per-endpoint allowlists supporting manual entries and optional remote allowlist URLs.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Exclusion group UUID |
| `name` | `String` | `NOT NULL`, `UNIQUE` | Unique name |
| `description` | `Text` | `NULL` | Optional description |
| `is_global` | `Boolean` | `NOT NULL`, `DEFAULT false` | Applied automatically to every endpoint |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT true` | Enables exclusions and scheduled refresh |
| `source_url` | `Text` / `LONGTEXT` | `NULL` | Write-only envelope containing the optional remote allowlist URL |
| `allow_empty` | `Boolean` | `NOT NULL`, `DEFAULT false` | Accepts a remote exclusion snapshot with zero valid domains |
| `refresh_interval_seconds` | `Integer` | `NULL` | Remote refresh cadence (`>= 60`) |
| `etag` | `Text` | `NULL` | Conditional GET `ETag` |
| `last_modified` | `Text` | `NULL` | Conditional GET `Last-Modified` |
| `last_status` | `String` | `NULL` | Latest remote sync status |
| `last_error` | `Text` | `NULL` | Latest remote sync error |
| `cached_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Manual + remote snapshot entries |
| `last_synced_at` | `DateTime` | `NULL` | Latest remote sync UTC timestamp |
| `next_refresh_at` | `DateTime` | `NULL` | Next scheduled remote sync UTC timestamp |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |
| `updated_at` | `DateTime` | `NOT NULL` | UTC timestamp |

### 7. `exclusion_snapshots`
Isolated 1:1 gzipped Last-Known-Good blobs for remote `exclusion_groups.source_url` feeds.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `exclusion_group_id` | `UUID` | `PRIMARY KEY`, `FK -> exclusion_groups.id ON DELETE CASCADE` | `fk_exclusion_snapshots_group` |
| `entry_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Distinct domain count across exact and wildcard entries |
| `snapshot_gzip` | `BLOB` / `BYTEA` / `LONGBLOB` | `NOT NULL` | Raw Gzip binary bytes (`Vec<u8>`, no Base64) preserving exact and wildcard scope |
| `captured_at` | `DateTime` | `NOT NULL` | UTC timestamp |

### 8. `exclusion_entries`
Manual domain allowlist entries inside an `exclusion_groups` row.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Entry UUID |
| `exclusion_group_id` | `UUID` | `NOT NULL`, `FK -> exclusion_groups.id ON DELETE CASCADE` | `fk_exclusion_entries_group` |
| `domain` | `String` | `NOT NULL` | Canonical lowercase domain |
| `match_subdomains` | `Boolean` | `NOT NULL`, `DEFAULT true` | Also excludes `*.domain` when `true` |
| `comment` | `Text` | `NULL` | Optional operator note |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Unique index: `idx_exclusion_entries_group_domain (exclusion_group_id, domain)`.

### 9. `export_endpoints`
Tokenized `/feed/v1/{token_secret}/...` feed definitions owned by an `api_keys` row.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Endpoint UUID |
| `owner_key_id` | `UUID` | `NOT NULL`, `FK -> api_keys.id ON DELETE CASCADE` | `fk_export_endpoints_owner` |
| `name` | `String` | `NOT NULL`, `UNIQUE` | Unique endpoint name |
| `description` | `Text` | `NULL` | Optional description |
| `token_digest` | `String` | `NOT NULL`, `UNIQUE` | Indexed SHA-256 hex digest of the URL secret |
| `token_sealed` | `Text` / `LONGTEXT` | `NULL` for legacy conversion | Recoverable token envelope for authorized endpoint responses |
| `default_format` | `String` | `NOT NULL`, `DEFAULT 'onlydomains'` | Default format tag for `/feed/v1/{token}/list.<ext>` across all 11 formats |
| `dedupe_subdomains_on_plain` | `Boolean` | `NOT NULL`, `DEFAULT false` | Fold subdomains on `onlydomains` (`hosts` always preserves explicit non-excluded subdomains) |
| `include_header_comments` | `Boolean` | `NOT NULL`, `DEFAULT true` | Prepend native comment header on text formats |
| `bound_ips` | `Text` | `NULL` | Comma-separated IP/CIDR/hostname ACL |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT true` | Active toggle |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |
| `updated_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Index: `idx_export_endpoints_owner (owner_key_id)`.

### 10. `export_endpoint_groups`
M:N join table linking `export_endpoints` to `list_groups`.

| Column | Type | Constraints |
| :--- | :--- | :--- |
| `endpoint_id` | `UUID` | `PRIMARY KEY (endpoint_id, list_group_id)`, `FK -> export_endpoints.id ON DELETE CASCADE` (`fk_eeg_endpoint`) |
| `list_group_id` | `UUID` | `PRIMARY KEY (endpoint_id, list_group_id)`, `FK -> list_groups.id ON DELETE CASCADE` (`fk_eeg_group`) |

### 11. `export_endpoint_exclusions`
M:N join table linking `export_endpoints` to non-global `exclusion_groups`.

| Column | Type | Constraints |
| :--- | :--- | :--- |
| `endpoint_id` | `UUID` | `PRIMARY KEY (endpoint_id, exclusion_group_id)`, `FK -> export_endpoints.id ON DELETE CASCADE` (`fk_eee_endpoint`) |
| `exclusion_group_id` | `UUID` | `PRIMARY KEY (endpoint_id, exclusion_group_id)`, `FK -> exclusion_groups.id ON DELETE CASCADE` (`fk_eee_exclusion`) |

### 12. `sync_logs`
Execution telemetry for scheduled and manual group/source/exclusion syncs (retains target name if FKs become `NULL`).

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Log UUID |
| `group_id` | `UUID` | `NULL`, `FK -> list_groups.id ON DELETE SET NULL` | `fk_sync_logs_group` |
| `source_id` | `UUID` | `NULL`, `FK -> list_sources.id ON DELETE SET NULL` | `fk_sync_logs_source` |
| `exclusion_group_id` | `UUID` | `NULL`, `FK -> exclusion_groups.id ON DELETE SET NULL` | `fk_sync_logs_excl` |
| `trigger_type` | `String` | `NOT NULL` | `"SCHEDULER"`, `"MANUAL"`, or `"EXCLUSION_SYNC"` |
| `target_name` | `Text` | `NOT NULL` | Target name snapshot |
| `status` | `String` | `NOT NULL` | `"SUCCESS"`, `"NOT_MODIFIED"`, `"HELD"`, `"DEGRADED"`, `"FAILED"` |
| `detected_format` | `String` | `NULL` | Parsed format identifier |
| `exact_domains_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active exact count |
| `wildcard_domains_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active wildcard count |
| `total_domains_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Active total count |
| `skipped_lines_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Skipped non-comment lines |
| `duration_ms` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Elapsed ms |
| `error_message` | `Text` | `NULL` | Error or degradation note |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Indexes: `idx_sync_logs_group_created_at (group_id, created_at DESC)`, `idx_sync_logs_source_created_at (source_id, created_at DESC)`, `idx_sync_logs_created_at (created_at DESC)`.

### 13. `audit_logs`
Immutable administrative audit trail (denormalizes acting key name/prefix so history survives key deletion).

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Audit UUID |
| `api_key_id` | `UUID` | `NULL`, `FK -> api_keys.id ON DELETE SET NULL` | `fk_audit_logs_api_key` |
| `api_key_name` | `Text` | `NOT NULL` | Acting key name snapshot |
| `api_key_prefix` | `String` | `NOT NULL` | Acting key prefix snapshot |
| `client_ip` | `Text` | `NOT NULL` | Resolved `ClientIp` |
| `action` | `String` | `NOT NULL` | e.g. `KEY_CREATE`, `GROUP_CREATE`, `SOURCE_CREATE`, `ENDPOINT_ROTATE` |
| `target_resource` | `Text` | `NOT NULL` | Formatted as `kind:id (name)` |
| `details` | `Text` | `NULL` | Optional context |
| `created_at` | `DateTime` | `NOT NULL` | UTC timestamp |

Indexes: `idx_audit_logs_created_at (created_at DESC)`, `idx_audit_logs_action_created_at (action, created_at DESC)`.

### 14. `exclusion_sources`
Individual remote allowlist feeds belonging to an `exclusion_groups` row (multi-source allowlists).

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PRIMARY KEY` | Exclusion source UUID |
| `exclusion_group_id` | `UUID` | `NOT NULL`, `FK -> exclusion_groups.id ON DELETE CASCADE` | `fk_exclusion_sources_group` |
| `name` | `String` | `NOT NULL` | Unique within `exclusion_group_id` |
| `source_url` | `Text` / `LONGTEXT` | `NOT NULL` | Sealed remote HTTP/HTTPS URL |
| `parser_mode` | `String` | `NOT NULL`, `DEFAULT 'AUTO'` | `"AUTO"` or explicit parser tag |
| `parser_config_json` | `Text` / `LONGTEXT` | `NULL` | Optional JSON parser configuration |
| `auth_header_name` | `String` | `NULL` | Optional HTTP authentication header name |
| `auth_header_value_encrypted` | `Text` / `LONGTEXT` | `NULL` | Sealed write-only HTTP auth header value |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT true` | Whether this exclusion source is active |
| `allow_empty` | `Boolean` | `NOT NULL`, `DEFAULT false` | Whether refresh can replace snapshot with 0 entries |
| `etag` | `Text` | `NULL` | Upstream `ETag` from last successful fetch |
| `last_modified` | `Text` | `NULL` | Upstream `Last-Modified` from last successful fetch |
| `last_status` | `String` | `NULL` | `"SUCCESS"`, `"NOT_MODIFIED"`, `"HELD"`, `"DEGRADED"`, `"FAILED"` |
| `last_error` | `Text` | `NULL` | Diagnostic message on degradation/failure |
| `cached_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Distinct domain count in active LKG snapshot |
| `last_synced_at` | `DateTime` | `NULL` | Timestamp of last sync attempt |
| `created_at` | `DateTime` | `NOT NULL` | UTC creation timestamp |
| `updated_at` | `DateTime` | `NOT NULL` | UTC last-updated timestamp |

Indexes: `idx_exclusion_sources_group (exclusion_group_id)`, `idx_exclusion_sources_group_name (exclusion_group_id, name)` (`UNIQUE`).

### 15. `exclusion_source_snapshots`
Isolated 1:1 gzipped Last-Known-Good blobs for `exclusion_sources`.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `exclusion_source_id` | `UUID` | `PRIMARY KEY`, `FK -> exclusion_sources.id ON DELETE CASCADE` | `fk_exclusion_source_snapshots_source` |
| `snapshot_gzip` | `BLOB` / `BYTEA` / `LONGBLOB` | `NOT NULL` | Raw Gzip binary bytes (`Vec<u8>`, no Base64) of canonical newline list |
| `content_sha256` | `String` | `NOT NULL` | SHA-256 hex digest of uncompressed snapshot text |
| `domains_count` | `BigInteger` | `NOT NULL`, `DEFAULT 0` | Distinct domain count in `snapshot_gzip` |
| `updated_at` | `DateTime` | `NOT NULL` | UTC timestamp when snapshot was captured/updated |
