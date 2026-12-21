# `simply_dns_list` — API Reference

Last Update: 2026-12-02

Exhaustive reference of every HTTP route, `CANONICAL_V1` signing rule, JSON DTO (`#[serde(deny_unknown_fields)]`), query filter, and error response exposed by `simply_dns_list` (`src/lib.rs`).

See also [GOALS.md](../specs/GOALS.md), [AGENT.MD](../../AGENT.MD), [SCHEMA.MD](SCHEMA.MD), and [.agents/skills/use-dns-list/SKILL.md](../../.agents/skills/use-dns-list/SKILL.md).

---

## 1. Route Map

| Method | Path | Auth | Handler |
| :--- | :--- | :--- | :--- |
| `GET` | `/health`, `/healthz` | None | `api::health_check` |
| `GET` | `/ready`, `/readyz` | None | `api::readiness_check` |
| `GET` | `/feed/v1/{token}/{leaf}` | URL token + `bound_ips` + owner export perm | `feed::serve_feed_leaf` |
| `GET` | `/feed/v1/{token}/{tag}/{leaf}` | URL token + `bound_ips` + owner export perm | `feed::serve_feed_tagged` |
| `GET` | `/api/auth/me` | `CANONICAL_V1` (any active key) | `api::get_me` |
| `GET` | `/api/keys` | `CANONICAL_V1` + Master | `api::list_api_keys` |
| `POST` | `/api/keys` | `CANONICAL_V1` + Master | `api::create_api_key` |
| `PUT`, `PATCH` | `/api/keys/{id}` | `CANONICAL_V1` + Master | `api::update_api_key` |
| `DELETE` | `/api/keys/{id}` | `CANONICAL_V1` + Master | `api::delete_api_key` |
| `POST` | `/api/keys/{id}/rotate` | `CANONICAL_V1` + Master | `api::rotate_api_key` |
| `POST` | `/api/keys/{id}/rotate-secret` | `CANONICAL_V1` + Master | `api::rotate_signing_secret` |
| `GET` | `/api/keys/{id}/secret` | `CANONICAL_V1` + Master | `api::get_key_secret` |
| `GET` | `/api/keys/{id}/permissions` | `CANONICAL_V1` + Master | `api::list_key_permissions` |
| `POST` | `/api/keys/{id}/permissions` | `CANONICAL_V1` + Master | `api::grant_key_permission` |
| `DELETE` | `/api/keys/{id}/permissions/{perm_id}` | `CANONICAL_V1` + Master | `api::revoke_key_permission` |
| `POST` | `/api/sources/test-fetch` | `CANONICAL_V1` + Master or any `can_manage_sources` | `api::test_fetch_source` |
| `GET` | `/api/groups` | `CANONICAL_V1` (Master: all; Daughter: granted) | `api::list_groups` |
| `POST` | `/api/groups` | `CANONICAL_V1` + Master | `api::create_group` |
| `GET` | `/api/groups/{id}` | `CANONICAL_V1` (Master or visible group) | `api::get_group` |
| `PUT` | `/api/groups/{id}` | `CANONICAL_V1` + Master | `api::update_group` |
| `DELETE` | `/api/groups/{id}` | `CANONICAL_V1` + Master | `api::delete_group` |
| `POST` | `/api/groups/{id}/refresh` | `CANONICAL_V1` + Master or `can_manage_sources` | `api::refresh_group` |
| `GET` | `/api/groups/{id}/sources` | `CANONICAL_V1` (Master or visible group) | `api::list_group_sources` |
| `POST` | `/api/groups/{id}/sources` | `CANONICAL_V1` + Master or `can_manage_sources` | `api::create_group_source` |
| `GET` | `/api/sources/{id}` | `CANONICAL_V1` (Master or visible group) | `api::get_source` |
| `PUT` | `/api/sources/{id}` | `CANONICAL_V1` + Master or `can_manage_sources` | `api::update_source` |
| `DELETE` | `/api/sources/{id}` | `CANONICAL_V1` + Master or `can_manage_sources` | `api::delete_source` |
| `POST` | `/api/sources/{id}/refresh` | `CANONICAL_V1` + Master or `can_manage_sources` | `api::refresh_source` |
| `GET` | `/api/exclusions` | `CANONICAL_V1` (any active key) | `api::list_exclusions` |
| `POST` | `/api/exclusions` | `CANONICAL_V1` + Master | `api::create_exclusion` |
| `GET` | `/api/exclusions/{id}` | `CANONICAL_V1` (Master or any group grant) | `api::get_exclusion` |
| `PUT` | `/api/exclusions/{id}` | `CANONICAL_V1` + Master | `api::update_exclusion` |
| `DELETE` | `/api/exclusions/{id}` | `CANONICAL_V1` + Master | `api::delete_exclusion` |
| `POST` | `/api/exclusions/{id}/refresh` | `CANONICAL_V1` + Master | `api::refresh_exclusion` |
| `GET` | `/api/exclusions/{id}/sources` | `CANONICAL_V1` (Master or any group grant) | `api::list_exclusion_sources` |
| `POST` | `/api/exclusions/{id}/sources` | `CANONICAL_V1` + Master | `api::create_exclusion_source` |
| `GET` | `/api/exclusion-sources/{id}` | `CANONICAL_V1` (Master or any group grant) | `api::get_exclusion_source` |
| `PUT` | `/api/exclusion-sources/{id}` | `CANONICAL_V1` + Master | `api::update_exclusion_source` |
| `DELETE` | `/api/exclusion-sources/{id}` | `CANONICAL_V1` + Master | `api::delete_exclusion_source` |
| `POST` | `/api/exclusion-sources/{id}/refresh` | `CANONICAL_V1` + Master | `api::refresh_exclusion_source` |
| `GET` | `/api/exclusions/{id}/entries` | `CANONICAL_V1` (Master or any group grant) | `api::list_exclusion_entries` |
| `POST` | `/api/exclusions/{id}/entries` | `CANONICAL_V1` + Master | `api::add_exclusion_entries` |
| `DELETE` | `/api/exclusions/{id}/entries/{entry_id}` | `CANONICAL_V1` + Master | `api::delete_exclusion_entry` |
| `GET` | `/api/endpoints` | `CANONICAL_V1` (Master sees all; Daughter sees owned endpoints with readable links) | `api::list_endpoints` |
| `POST` | `/api/endpoints` | `CANONICAL_V1` (Master or `can_export` on all groups) | `api::create_endpoint` |
| `GET` | `/api/endpoints/{id}` | `CANONICAL_V1` + owner or Master | `api::get_endpoint` |
| `PUT`, `PATCH` | `/api/endpoints/{id}` | `CANONICAL_V1` + owner or Master | `api::update_endpoint` |
| `DELETE` | `/api/endpoints/{id}` | `CANONICAL_V1` + owner or Master | `api::delete_endpoint` |
| `POST` | `/api/endpoints/{id}/rotate` | `CANONICAL_V1` + owner or Master | `api::rotate_endpoint_token` |
| `PUT` | `/api/endpoints/{id}/owner` | `CANONICAL_V1` + Master | `api::reassign_endpoint_owner` |
| `GET` | `/api/endpoints/{id}/preview` | `CANONICAL_V1` + owner or Master | `api::preview_endpoint` |
| `GET` | `/api/sync-logs` | `CANONICAL_V1` (Master: all; Daughter: visible groups) | `api::list_sync_logs` |
| `GET` | `/api/settings` | `CANONICAL_V1` + Master | `api::get_settings` |
| `GET` | `/api/audit-logs` | `CANONICAL_V1` + Master | `api::list_audit_logs` |
| `GET` | *(fallback)* | None | `ServeDir::new("static")` |

---

## 2. Authentication (`CANONICAL_V1`), Strict Extractors & Errors

### `CANONICAL_V1` Signing

Every `/api/*` route enforces `middleware::auth_middleware`:
- Required headers:
  - `X-API-Key`: plaintext API key.
  - `X-Timestamp`: UTC Unix epoch seconds (`|now - X-Timestamp| <= SIGNATURE_MAX_AGE_SECONDS`, default `300`).
  - `X-Signature-256`: `sha256=<hex>` HMAC-SHA256 using the key's decrypted signing secret.
- Canonical payload (`METHOD\nTARGET\nTIMESTAMP\nRAW_BODY`, max body `8 MiB` / `MAX_REQUEST_BODY_BYTES`):
  - `METHOD`: uppercase HTTP verb.
  - `TARGET`: `OriginalUri` path + query string as received by the router (before `.nest("/api", ...)`).
  - `TIMESTAMP`: exact `X-Timestamp` header string.
  - `RAW_BODY`: exact raw HTTP body bytes (empty for bodyless requests).
- Single-use anti-replay (`src/replay.rs`) consumes a verified signature for the entire replay window, even if the handler returns `5xx`. The ledger retains entries for twice the configured skew plus one second and returns `503` when all 250,000 slots are live.
- After an ambiguous mutation response or transport failure, check the resource and audit logs with fresh signed reads. For a token rotation, read the endpoint to retrieve the current URL. Submit another mutation with a fresh timestamp and signature only after confirming the previous operation's outcome.
- Signed API responses carry `Cache-Control: no-store`. The dashboard uses a same-origin CSP and `Referrer-Policy: no-referrer`, with CORS disabled.
- `bound_ips` (along with feed rate limiting and audit logging) resolves the effective client IP after signature verification with fail-closed `TRUSTED_PROXIES` precedence:
  1. If the normalized peer IP is **not** in `TRUSTED_PROXIES`, ignore `X-Forwarded-For` and `X-Real-IP` and return the normalized peer IP.
  2. If the normalized peer IP **is** in `TRUSTED_PROXIES`, collect comma-separated non-empty trimmed hops across all `X-Forwarded-For` headers and traverse right-to-left:
     - If any non-empty hop fails ASCII/IP parsing, fail closed out of `X-Forwarded-For` immediately (do not skip malformed hops to continue left).
     - Otherwise select the first valid non-trusted normalized IP encountered right-to-left.
  3. If `X-Forwarded-For` is absent, empty, trusted-only, or aborted on an unparseable hop, inspect all `X-Real-IP` headers: accept `X-Real-IP` only when every present header is valid ASCII, parses to an `IpAddr`, all values normalize to the same IP, and that IP is non-trusted.
  4. Otherwise fall back to the normalized peer IP.

### Strict Payload & Error Model

- Every JSON body (`StrictJson`), query (`StrictQuery`), and path (`StrictPath`) uses `#[serde(deny_unknown_fields)]` where applicable; unknown JSON fields or unknown query parameters return `400 Bad Request`.
- Timestamps serialize in RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) and accept RFC 3339 or naive ISO-8601 UTC on input.
- Standard error body:
  ```json
  { "error": "<human-readable message>" }
  ```
- Conflict with dependency inventory (`DELETE /api/keys/{id}` when owning endpoints without `?reassign_to=`): `409 Conflict` with:
  ```json
  {
    "error": "key still owns 1 endpoint(s); reassign or delete them first, or pass ?reassign_to=<key_id>",
    "owned_endpoints": [{ "id": "<uuid>", "name": "<endpoint-name>" }]
  }
  ```

---

## 3. Probes (`GET /health*`, `GET /ready*`)

- `GET /health` & `GET /healthz`: returns `200 OK` `{"status":"ok","service":"simply_dns_list"}`.
- `GET /ready` & `GET /readyz`: verifies DB connectivity (`ApiKey` count), `MasterPin` pinned, and `DnsCache::is_hydrated()`:
  - Ready: `200 OK` `{"status":"ready","hydrated":true}`.
  - Not ready: `503 Service Unavailable` `{"status":"not_ready","hydrated":<bool>}`. Startup stops before opening the listener if a stored snapshot fails verification.

---

## 4. Public Feeds (`/feed/v1/{token}/...`)

- `GET /feed/v1/{token}/list.{ext}` uses `endpoint.default_format` unless `?format=` overrides it.
- `GET /feed/v1/{token}/{tag}.{ext}` and `GET /feed/v1/{token}/{tag}/list.{ext}` render `{tag}`. If supplied, `?format=` must resolve to the same format.
- `GET /feed/v1/{token}/exceptions.txt` and `GET /feed/v1/{token}/{tag}/exceptions.txt` render companion allowlist exceptions (`text/plain; charset=utf-8`) for `onlydomains` and `wildcard`. Other formats return `404 Not Found` after `403` access checks. Supplying `?mode=` or `?leading_dot=` on `exceptions.txt` returns `400 Bad Request`.
- Optional `?mode=list` (default) or `?mode=standalone` on `onlydomains` and `wildcard` (`400 Bad Request` on other formats or unsupported `mode` values):
  - `onlydomains?mode=standalone`: drops blocked parent domains that cover active exclusions while keeping safe non-excluded children.
  - `wildcard?mode=standalone`: drops `*.parent` wildcard rules that cover active exclusions and retains the bare apex `parent` plus safe children.

Supported output formats (`OutputFormat`):
- `onlydomains` (alias `domains`) -> `text/plain; charset=utf-8` (`.txt`). Default `list.txt` retains blocked parents and pairs with `exceptions.txt`; `?mode=standalone` drops blocked parents.
- `wildcard` -> `text/plain; charset=utf-8` (`.txt`). Default `list.txt` retains `*.parent` rules covering active exclusions and pairs with `exceptions.txt`; `?mode=standalone` drops `*.parent` and retains bare apex `parent` plus safe children.
- `adblock` (alias `abp`) -> `text/plain; charset=utf-8` (`.txt`). Emits `@@||domain^` exceptions under retained recursive blocks.
- `dnsmasq` -> `text/plain; charset=utf-8` (`.txt`)
- `rpz` -> `text/plain; charset=utf-8` (`.txt`)
- `hosts` -> `text/plain; charset=utf-8` (`.txt`). Always renders `plain_domains` (retains explicit non-excluded subdomains even when `dedupe_subdomains_on_plain = true`).
- `unbound` -> `text/plain; charset=utf-8` (`.txt`)
- `controld` (aliases `control-d`, `control_d`) -> `application/json; charset=utf-8` (`.json`)

- `squid` (aliases `opnsense-squid`, `squid-acl`, `squidacl`) -> `text/plain; charset=utf-8` (`.acl`, `.domains`). Emits bare domains. Use `?leading_dot=true` to prefix domains with a dot. Supports `?category=<name>` (comma-separated, case-insensitive, e.g. `?category=UT1.cat-game` or `?category=ut1.cat-game,ut1.cat-ads`).
- `squiddot` (aliases `squid-dot`, `squid_dot`, `dstdomain`, `squid-dstdomain`, `squid_dstdomain`) -> `text/plain; charset=utf-8` (`.acl`, `.domains`). Always prefixes domains with a dot. `?leading_dot=false` returns `400 Bad Request`. Supports `?category=<name>` (comma-separated, case-insensitive).
- `squidguard` (aliases `squid-guard`, `squid_guard`, `ut1`) -> `application/gzip` (`.tar.gz`). Contains only `<banlist-slug>/domains` files for single-file/single-category `ListSource` records and `<banlist-slug>.<category-slug>/domains` (lowercase ASCII, e.g. `ut1.cat-game/domains`) for multi-category TAR archives (disambiguated on collision), with `blocklist/domains` as the fallback. Supports `?category=<name>` (comma-separated, case-insensitive) to filter archive members.

`?category=` applies only to `squid`, `squiddot`, and `squidguard` (`400 Bad Request` on other formats or `exceptions.txt`, `400 Bad Request` on empty/malformed values, `404 Not Found` when no category on the endpoint matches).

A mismatched extension returns `404 Not Found` after endpoint activity, IP ACL, and owner
grants are checked. The advertised default path uses `list.acl` for Squid ACLs,
`list.tar.gz` for SquidGuard, `list.json` for Control D, and `list.txt` for other formats.
Squid lists contain LF-separated ASCII FQDNs in reverse-label order. Active exclusions remove
matched domains and covering ancestors before subdomain compression.

Exact-only exclusions remove the FQDN from `onlydomains` and `hosts`. RPZ preserves the wildcard
block and uses `domain CNAME rpz-passthru.` when the FQDN or an ancestor has a retained wildcard block. Adblock uses `@@||domain^` for native allowlist exceptions under retained blocks. `dnsmasq`, `unbound`, and
`controld` retain ancestor blocks and use their native exceptions. Those exceptions operate at
zone scope, so an exact-only exclusion can also bypass descendants of the excluded FQDN.

Response headers & caching:
- `200 OK`: `Content-Type`, `ETag` (`"<sha256-hex>"` over the endpoint ID, format, variant, and wire body), `Last-Modified` (RFC 7231 IMF-fixdate updated on compilation/category mutation), `Vary: Accept-Encoding`, `Cache-Control: private, no-cache`, and `X-DNS-Domains-Count: <usize>`.
- Pre-compressed RAM gzip: when `Accept-Encoding` permits `gzip` (respecting RFC 9110 `;q=0` rejections), non-`SquidGuard` responses serve pre-compressed RAM bytes with `Content-Encoding: gzip`. `SquidGuard` archives are never double-gzipped.
- Squid ACLs advertise `Content-Disposition: inline; filename="<safe-slug>.acl"`. SquidGuard uses `attachment; filename="<safe-slug>.tar.gz"`.
- `304 Not Modified`: evaluated with `If-None-Match` taking precedence over `If-Modified-Since` (RFC 7231 / RFC 850 / `asctime()` HTTP-dates), returning `ETag`, `Last-Modified`, `Vary: Accept-Encoding`, and `Cache-Control: private, no-cache` with an empty body.
- Successful `200` and `304` responses carry `Cache-Control: private, no-cache`. Every revalidation checks current access. Feed errors carry `Cache-Control: no-store`.
- `403 Forbidden`: endpoint `is_active = false`, `bound_ips` mismatch, owner key missing/inactive, or owner key lacks an export grant for a linked source group or read access to linked exclusions.
- `404 Not Found`: unknown `token_secret` (verified in constant time) or invalid leaf.
- `429 Too Many Requests`: sliding-window `RateLimiter` exceeded (`Retry-After: <seconds>`). The service reserves per-IP probe capacity before lookup and bounds total in-flight authentication to 128 requests. A denied request consumes the per-IP probe quota. Authorized pulls use a separate bucket for each `(client_ip, endpoint_id, format)` (default `15` requests per `120s`).

---

## 5. Identity & API Keys (`/api/auth/me`, `/api/keys*`)

- `GET /api/auth/me` -> `KeyResponse`:
  `id`, `name`, `prefix`, `bound_ips`, `is_master`, `is_active`, `parent_key_id`, `owned_endpoint_count`, `permissions` (`KeyPermissionView[]`), `created_at`, `updated_at`.
- `GET /api/keys` *(Master)* -> `KeyResponse[]` ordered by `is_master DESC, created_at DESC`.
- `POST /api/keys` *(Master)* -> `CreateKeyPayload`:
  ```json
  {
    "name": "opnsense-operator",
    "bound_ips": "198.51.100.10/32",
    "is_active": true,
    "permissions": [
      { "list_group_id": "<uuid>", "can_manage_sources": true, "can_export": true }
    ]
  }
  ```
  - `is_master` is structurally absent (`deny_unknown_fields`). `is_active` and `permissions[].can_export` default to `true`; `can_manage_sources` defaults to `false`.
  - Returns `201 Created` `MintedKeyResponse` (flattened `KeyResponse` + one-time `api_key` and `signing_secret`).
- `PUT /api/keys/{id}` & `PATCH /api/keys/{id}` *(Master)* -> `UpdateKeyPayload`:
  `{ "name"?: string, "bound_ips"?: string, "is_active"?: bool }` -> `200 OK` `KeyResponse` (never includes `api_key` or `signing_secret`). On the Master key, only `bound_ips` may change (`403` otherwise); `""` clears `bound_ips`. Across all `KeyResponse` and `MintedKeyResponse` endpoints (`GET /api/auth/me`, `GET /api/keys`, `POST /api/keys`, `PUT`/`PATCH /api/keys/{id}`, `POST /api/keys/{id}/rotate`), `owned_endpoint_count` reflects the key's exact current export endpoint count.
- `DELETE /api/keys/{id}?reassign_to=<uuid>` *(Master)* -> `204 No Content` (refuses Master deletion with `403`, refuses deleting a key owning endpoints without `?reassign_to=` with `409 ConflictWithDetails`).
- `POST /api/keys/{id}/rotate` *(Master)* -> `200 OK` `MintedKeyResponse` (Daughter only; rotates both `X-API-Key` and `signing_secret`).
- `POST /api/keys/{id}/rotate-secret` *(Master)* -> `200 OK` `{ "id", "name", "prefix", "signing_secret" }` (Daughter only).
- `GET /api/keys/{id}/secret` *(Master)* -> `200 OK` `{ "id", "name", "prefix", "signing_secret" }` (Daughter only; audited as `KEY_SECRET_VIEW`).
- `GET /api/keys/{id}/permissions` *(Master)* -> `KeyPermissionView[]`.
- `POST /api/keys/{id}/permissions` *(Master)* -> `GrantKeyPermissionPayload`:
  `{ "list_group_id": "<uuid>", "can_manage_sources": false, "can_export": true }` -> upserts and returns `KeyPermissionView`.
- `DELETE /api/keys/{id}/permissions/{perm_id}` *(Master)* -> `204 No Content`.

---

## 6. List Groups (`/api/groups*`)

- `GET /api/groups` -> `GroupResponse[]` (`id`, `name`, `description`, `refresh_interval_seconds`, `is_active`, `last_refreshed_at`, `next_refresh_at`, `cached_exact_count`, `cached_wildcard_count`, `cached_total_count`, `source_count`, `active_source_count`, `created_at`, `updated_at`).
- `POST /api/groups` *(Master)* -> `CreateGroupPayload`:
  `{ "name": "threat-domains", "description"?: string, "refresh_interval_seconds"?: i32 (>= 60, default 3600), "is_active"?: bool (default true) }` -> `201 Created` `GroupResponse`.
  Create and update also accept `refresh_interval_secs` as an alias for `refresh_interval_seconds`. Responses use `refresh_interval_seconds`.
- `GET /api/groups/{id}` -> `GroupDetailResponse` (flattened `GroupResponse` + `sources: SourceResponse[]`).
- `PUT /api/groups/{id}` *(Master)* -> `UpdateGroupPayload`:
  `{ "name"?: string, "description"?: string, "refresh_interval_seconds"?: i32 (>= 60), "is_active"?: bool }` -> updates DB, recompiles `DnsCache`, returns `GroupResponse`.
- `DELETE /api/groups/{id}` *(Master)* -> `204 No Content` (removes snapshots and recompiles `DnsCache`).
- `POST /api/groups/{id}/refresh` *(Master or `can_manage_sources`)* -> synchronously refreshes all active sources in group and returns `SyncExecutionSummary`. Concurrent group refreshes return `409 Conflict`.

---

## 7. Sources & Dry-Run Test Fetch (`/api/sources*`, `/api/groups/{id}/sources`)

Supported `parser_mode` values: `AUTO` (default), `DOMAINS` (alias `ONLYDOMAINS`), `WILDCARD`, `HOSTS`, `ADBLOCK` (`ABP`), `DNSMASQ`, `RPZ`, `UNBOUND`, `URLS` (`URL`), `CSV`, `JSON` (`JSONL`), `CONTROLD` (`CONTROL_D`, `CONTROL-D`).

- `POST /api/sources/test-fetch` *(Master or any `can_manage_sources`)* -> `TestFetchRequest`:
  ```json
  {
    "source_url": "https://feeds.example.org/blocklist.txt",
    "manual_content": null,
    "parser_mode": "AUTO",
    "parser_config_json": "{\"allow_empty\":false}",
    "outbound_headers": { "Accept": "text/plain" },
    "user_agent": "simply_dns_list/1.0"
  }
  ```
  Returns `TestFetchResponse` with `http_status`, `detected_format`, `exact_domains_count`, `wildcard_domains_count`, `total_domains_count`, `skipped_lines_count`, `duration_ms`, `exact_sample` (max 50), `wildcard_sample` (max 50), and `error`.
  When available, `skip_breakdown` includes `ip_literals`, `reserved_local`, `scoped_adblock`, `inactive_controld` (disabled or non-block rules), `malformed`, `duplicates`, and `protected_suffixes`. These count entries, including individual HOSTS aliases and duplicates. Protected suffixes are removed before counts and samples are returned and are added to `skipped_lines_count`.
  A remote feed that parses to zero valid domains returns `200 OK` with the parse diagnostics and `error` set to `upstream returned 0 valid domains; verify the feed URL and parser settings or explicitly enable allow_empty`. Set `"allow_empty": true` inside `parser_config_json` to accept this result with `error: null`.
- `GET /api/groups/{id}/sources` -> `SourceResponse[]`.
- `POST /api/groups/{id}/sources` *(Master or `can_manage_sources`)* -> `CreateSourcePayload`:
  `{ "name": string, "source_kind"?: "REMOTE_URL" | "MANUAL", "source_url"?: string, "manual_content"?: string, "parser_mode"?: string, "parser_config_json"?: string (JSON object), "outbound_headers"?: object, "user_agent"?: string, "is_active"?: bool (default true) }`.
  `MANUAL` sources parse and hydrate `source_snapshots` + `DnsCache` immediately (`201 Created`). The 8 MiB signed JSON request limit applies to create and update on every database backend.
- `GET /api/sources/{id}` -> `SourceResponse`. Source responses expose `has_source_url`, `has_outbound_headers` and `has_user_agent` flags. The URL, header values and User-Agent are write-only.
- `PUT /api/sources/{id}` *(Master or `can_manage_sources`)* -> `UpdateSourcePayload` (same optional fields. Changing URL, source kind, parser mode, parser configuration or outbound settings clears stored upstream validators).
- `DELETE /api/sources/{id}` *(Master or `can_manage_sources`)* -> `204 No Content`.
- `POST /api/sources/{id}/refresh` *(Master or `can_manage_sources`)* -> `SyncExecutionSummary`:
  `status` (`SUCCESS`, `NOT_MODIFIED`, `HELD`, `DEGRADED`, `FAILED`), `detected_format`, `exact_domains_count`, `wildcard_domains_count`, `total_domains_count`, `skipped_lines_count`, `duration_ms`, `error_message`.

Daughter reads and mutations filter sources by group grants. A missing or ungranted ID yields the same `403` body for a Daughter, and Master requests for a missing ID yield `404`. Daughters can manage only their own endpoints. Master alone creates and delegates keys.

An update that omits write-only fields preserves them. Use `outbound_headers: {}` to clear
saved header settings and `user_agent: ""` to clear the dedicated User-Agent.
Replace or clear both saved values as applicable before changing to a different origin.
The entire remote URL is write-only, including credentials embedded in paths or queries.
HTTP URL userinfo is rejected.

Concurrent source refreshes or edits of the same source return `409 Conflict`. Conditional upstream GETs apply to the configured URL. Redirect hops fetch a fresh body. Configured request headers and User-Agent apply only to the original scheme, host, and effective port. The service honors valid `Retry-After` values on `429` and `503` within the total fetch deadline.

`parser_config_json` options (must be a JSON object string):
- For compatibility, legacy `"user_agent"` and `"headers"` inputs are extracted into sealed outbound settings. Use top-level `outbound_headers` and `user_agent` for new requests. The dedicated `user_agent` takes precedence over the legacy user agent, header map and default agent in that order.
- `"allow_empty": true` accepts zero exportable domains in remote test fetches and refreshes. Emptiness and shrink checks count domains after reserved-name and ICANN public suffix filtering. By default, both report an error and a refresh retains any previous snapshot.
- `"hold": true` pauses remote fetches and keeps the last snapshot in active exports. `"allow_shrink": true` accepts sudden drops. By default, feeds with at least 10 prior records enter `HELD` when the new count falls below 10% of the prior count. `"min_domain_ratio"` can set a floor between 0 and 1.
- `"min_domains": 1000` requires at least that many valid domains after public suffix filtering. A smaller result fails even when `allow_empty` or `allow_shrink` is enabled. Any previous snapshot stays active. The threshold must be a non-negative integer.
- JSON `"field"`, `"json_field"`, `"path"`, or `"json_path"` selects a field or dot path. Records missing it are skipped.
- CSV `"column_index"` (integer) or `"column"` (integer or header name) selects the indicator column. Set `"has_header": false` to read from the first data row. Single-column data also works in explicit `CSV` mode.
- TAR `"tar_member"` selects a relative file path. `"archive_path_prefix"` selects files under a relative directory. TAR members undergo archive safety checks before selection. Descriptive files named `usage`, `readme`, `license`, `copyright`, or `categories` (including extensions), and `.pdf`, `.doc`, or `.docx` members are skipped case-insensitively.
- TAR feeds can be plain, gzip-compressed, or bzip2-compressed. XZ and Zstandard archives are rejected.
  ZIP members can use Stored or Deflate. Deflated ZIP members are rejected when they expand beyond
  200 times the compressed bytes consumed and exceed 64 KiB. The configured byte ceiling applies independently.

---

## 8. Exclusions / Allowlists (`/api/exclusions*`, `/api/exclusion-sources*`)

In remote allowlists, `example.com` allows the apex alone and `*.example.com` allows the apex and all descendants. Existing snapshots retain the scope encoded in each entry. To keep subtree coverage for a previously bare entry, add the wildcard prefix upstream and refresh.

- `GET /api/exclusions` *(any active key)* -> `ExclusionGroupResponse[]` (includes `cached_count` union across manual entries, legacy snapshot, and active `exclusion_sources`, plus `manual_entry_count`, `source_count`, and `active_source_count`).
- `POST /api/exclusions` *(Master)* -> `CreateExclusionPayload`:
  `{ "name": string, "description"?: string, "is_global"?: bool (default false), "is_active"?: bool (default true), "source_url"?: string, "allow_empty"?: bool (default false), "refresh_interval_seconds"?: i32 (>= 60, defaults to 3600 when source_url is set) }` -> `201 Created`.
- `GET /api/exclusions/{id}` *(Master or any group grant)* -> `ExclusionGroupDetailResponse` (flattened `ExclusionGroupResponse` + `entries: exclusion_entry::Model[]` + `sources: ExclusionSourceResponse[]`).
- `PUT /api/exclusions/{id}` *(Master)* -> `UpdateExclusionPayload` (`""` clears `source_url` and deletes remote snapshot) -> `200 OK` `ExclusionGroupResponse`.
  When `source_url` (after update) or active child `exclusion_sources` exist (`has_remote = true`), `refresh_interval_seconds < 60` (including `0`) returns `400 Bad Request`, omitting `refresh_interval_seconds` preserves the existing interval (or defaults to `3600` when unset), and `>= 60` succeeds (`200 OK`). When neither `source_url` nor active child `exclusion_sources` exist, `0` clears the scheduled interval (`null`) and `>= 60` succeeds (`200 OK`).
  Responses include `has_source_url`, `allow_empty`, `is_active` and `next_refresh_at`. The URL is write-only and omission on update preserves it. Disabling a group suspends its exclusions and
  scheduled refreshes. Changes to activation or refresh cadence recalculate the next remote refresh.
- `DELETE /api/exclusions/{id}` *(Master)* -> `204 No Content`.
- `POST /api/exclusions/{id}/refresh` *(Master)* -> `SyncExecutionSummary`. Refreshes the legacy `source_url` (if set) and all active child `exclusion_sources`. Concurrent refreshes or edits of the same exclusion return `409 Conflict`.
  Empty remote results preserve the current snapshot unless `allow_empty` is true. A remote list with at least 10 prior
  exclusions enters `HELD` if a nonempty refresh falls below 10% of the prior remote count.
- `GET /api/exclusions/{id}/sources` *(Master or any group grant)* -> `ExclusionSourceResponse[]` (credentials redacted via `has_source_url`, `auth_header_name`, `has_auth_header`).
- `POST /api/exclusions/{id}/sources` *(Master)* -> `CreateExclusionSourcePayload`:
  `{ "name": string, "source_url": string, "parser_mode"?: string ("AUTO"), "parser_config_json"?: string, "auth_header_name"?: string, "auth_header_value"?: string, "is_active"?: bool (default true), "allow_empty"?: bool (default false) }` -> `201 Created` `ExclusionSourceResponse`.
- `GET /api/exclusion-sources/{id}` *(Master or any group grant)* -> `ExclusionSourceResponse`.
- `PUT /api/exclusion-sources/{id}` *(Master)* -> `UpdateExclusionSourcePayload` (same optional fields; `""` clears `auth_header_name`/`auth_header_value` or `parser_config_json`; changing origin requires replacing or clearing saved auth header; clears `etag`/`last_modified` when fetch/parser settings change) -> `200 OK` `ExclusionSourceResponse`.
- `DELETE /api/exclusion-sources/{id}` *(Master)* -> `204 No Content` (deletes snapshot, recomputes parent `cached_count`, recompiles `DnsCache`).
- `POST /api/exclusion-sources/{id}/refresh` *(Master)* -> `SyncExecutionSummary` (preserves Last-Known-Good `exclusion_source_snapshots` on error and recomputes parent `cached_count`).
- `GET /api/exclusions/{id}/entries` *(Master or any group grant)* -> `exclusion_entry::Model[]`.
- `POST /api/exclusions/{id}/entries` *(Master)* -> `BulkAddExclusionEntriesPayload`:
  `{ "domains"?: string[], "domain"?: string, "match_subdomains"?: bool (default true; also accepts alias "is_wildcard"), "comment"?: string }`
  (items may also be newline/comma/semicolon/whitespace-separated; `*.example.com` forces `match_subdomains = true`) -> `201 Created` `{ "added_count", "skipped_count", "invalid_domains", "entries" }`.
- `DELETE /api/exclusions/{id}/entries/{entry_id}` *(Master)* -> `204 No Content`.

---

## 9. Export Endpoints (`/api/endpoints*`)

The feed path uses a bearer token. A unique SHA-256 digest supports lookup.
Creation and rotation return the endpoint metadata plus `token_secret`, `feed_path` and
`format_paths` (all 11 format URLs). Save the URL from the issuance response.
Endpoint list, detail, update and ownership reassignment return metadata only.

- `GET /api/endpoints` -> `EndpointResponse[]` (Master sees all; Daughter sees owned endpoints whose linked groups and exclusions are readable).
  Includes `id`, `owner_key_id`, `owner_key_name`, `name`, `description`, `default_format`, `dedupe_subdomains_on_plain`, `include_header_comments`, `bound_ips`, `is_active`, `group_ids`, `exclusion_group_ids`, `compiled_domains_count`, `excluded_domains_count`, `created_at`, `updated_at`.
- `POST /api/endpoints` -> `CreateEndpointPayload`:
  `{ "name": string, "description"?: string, "default_format"?: string ("onlydomains"), "dedupe_subdomains_on_plain"?: bool (false), "include_header_comments"?: bool (true), "bound_ips"?: string, "is_active"?: bool (true), "group_ids"?: Uuid[], "exclusion_group_ids"?: Uuid[] }`.
  Daughter keys must hold `can_export` on every `list_group_id` in `group_ids`. Returns `201 Created` with the issued token and URLs.
- `GET /api/endpoints/{id}` *(owner or Master)* -> `EndpointResponse`. A Daughter receives `403 Forbidden`
  when the endpoint is missing or outside its ownership or linked-resource read grants.
  Preview, update, deletion and token rotation apply the same read checks.
- `PUT/PATCH /api/endpoints/{id}` *(owner or Master)* -> `UpdateEndpointPayload` -> `EndpointResponse` (recompiles `DnsCache`).
  Create and update require exclusion-detail access to link any `exclusion_group_ids`. A Daughter
  needs at least one `can_manage_sources` or `can_export` grant. Access is checked before resolving
  IDs.
- `DELETE /api/endpoints/{id}` *(owner or Master)* -> `204 No Content`.
- `POST /api/endpoints/{id}/rotate` *(owner or Master)* -> returns the new token and URLs and immediately invalidates the previous token.
- `PUT /api/endpoints/{id}/owner` *(Master)* -> `ReassignOwnerPayload` `{ "owner_key_id": "<uuid>" }` -> `EndpointResponse`.
- `GET /api/endpoints/{id}/preview?format=<tag>&limit=<1..=1000>` *(owner or Master)* -> `EndpointPreviewResponse`:
  `endpoint_id`, `format`, `total_domains_count`, `excluded_count`, `etag`, `lines`, `preview_text`.
  `excluded_count` counts unique domains omitted from the blocklist or emitted as native bypasses.
  A SquidGuard preview shows the domain lines in archive member order.

---

## 10. Sync Logs, Settings & Audit Logs

- `GET /api/sync-logs` -> `SyncLogQuery` (`group_id`, `source_id`, `exclusion_group_id`, `status`, `trigger_type`, `limit` `1..=500` default `50`, `offset` default `0`) -> `sync_log::Model[]`. Master sees all; Daughter keys see logs belonging to groups they have `can_manage_sources` or `can_export` on.
- `GET /api/settings` *(Master)* -> `SettingsResponse`:
  `trusted_proxies`, `encryption_enabled`, `signature_max_age_seconds`, `max_decompressed_bytes`, `fetch_timeout_seconds`, `sync_log_retention_days`, `audit_log_retention_days`, `feed_rate_limit_max_requests`, `feed_rate_limit_window_seconds`, `scheduler_tick_seconds`, `api_key_count`, `group_count`, `source_count`, `exclusion_group_count`, `endpoint_count`, `sync_log_count`, `audit_log_count`, `cached_unique_domains_count`.
- `GET /api/audit-logs` *(Master)* -> `AuditLogQuery`:
  Filters: `api_key_name` / `api_key` (matches `api_key_name`, `api_key_prefix`, or exact `api_key_id` UUID), `action` (substring), `action_exact` (complete code), `target_resource`, `client_ip`, `from` / `since` (`>=` RFC 3339 / ISO-8601), `until` (inclusive `<=` RFC 3339 / ISO-8601), `limit` (`1..=500` default `50`), `offset` (default `0`).
  Returns `AuditLogView[]` (flattened `audit_log::Model` + `timestamp` RFC 3339 UTC alias).
