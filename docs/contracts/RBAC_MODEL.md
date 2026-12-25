# RBAC Model (`simply_dns_list`)

Defines the role hierarchy, `MasterPin` runtime and schema invariants, `api_key_permissions` precedence rules, endpoint ownership isolation, live `/feed/v1/*` re-verification, and the route authorization matrix for `simply_dns_list`.

---

## 1. Principals & Authentication Boundary

| Principal | Auth Mechanism | Notes |
| :--- | :--- | :--- |
| **`Master`** | `CANONICAL_V1` HMAC-SHA256 (`X-API-Key`, `X-Timestamp`, `X-Signature-256`) | Sole `api_keys` row matching both DB `is_master = true` and immutable runtime `MasterPin`. |
| **`Daughter`** | `CANONICAL_V1` HMAC-SHA256 (`X-API-Key`, `X-Timestamp`, `X-Signature-256`) | Delegated API key created by `Master` with `is_master = false` and scoped `api_key_permissions` rows (`can_manage_sources`, `can_export`). |
| **`feed-consumer`** | URL bearer token (`/feed/v1/{token}/...`) | Unauthenticated HTTP pull guarded by `is_active`, `bound_ips`, real-time owner `can_export` re-verification, and separate rate-limit stores (probe vs valid pull). |
| **`public`** | Unauthenticated | Accesses `/health`, `/healthz`, `/ready`, `/readyz`, and static WebUI assets (`/`). |

Every `/api/*` request passes `middleware::auth_middleware`:
- Validates `X-API-Key`, `X-Timestamp` (within `±SIGNATURE_MAX_AGE_SECONDS`, default `300s`), and `X-Signature-256` (`sha256=<hex>`) over `METHOD\nTARGET\nTIMESTAMP\nRAW_BODY` using Axum `OriginalUri` (`MAX_REQUEST_BODY_BYTES = 8 MiB`).
- Verifies constant-time HMAC-SHA256 and consumes the signature digest in the single-use `ReplayGuard` (even if the downstream handler returns `5xx`).
- Resolves client IP through `TRUSTED_PROXIES` right-to-left `X-Forwarded-For` peeling (failing closed on malformed/non-ASCII hops and falling back to a single consistent `X-Real-IP` when all forwarded hops are trusted or `X-Forwarded-For` cannot be resolved) and enforces per-key `bound_ips` (`403 Forbidden` on mismatch).
- Uses strict JSON/query decoding (`#[serde(deny_unknown_fields)]`), preventing `is_master` injection or unknown fields.

---

## 2. `MasterPin` Single-Master Invariant

`simply_dns_list` enforces a strict single-Master invariant across SQL storage and process memory:

1. **Schema guard**: `idx_api_keys_master_marker` (standard `UNIQUE` index over the generated nullable column `master_marker`, `CASE WHEN is_master THEN 1 ELSE NULL END`) ensures at most one `api_keys` row holds Master status. Startup aborts if the index is absent, no Master exists after bootstrap, or duplicates exist.
2. **Process-lifetime pin**: `MasterPin` stores the unique Master UUID in a `tokio::sync::OnceCell<Uuid>` with no runtime mutation or re-election path.
3. **Silent demotion on tamper**: If a database row claims `is_master = true` with a UUID differing from `MasterPin`, `MasterPin::authenticate()` logs a tamper alert and sets `caller.is_master = false` in memory for the request instead of granting privilege.
4. **API-level Master protections**:
   - `PUT`/`PATCH /api/keys/{master_id}` permits only `bound_ips` updates; supplying `name` or `is_active` returns `403 Forbidden`.
   - `DELETE /api/keys/{master_id}` -> `403 Forbidden`.
   - `POST /api/keys/{master_id}/rotate` -> `403 Forbidden`.
   - `POST /api/keys/{master_id}/rotate-secret` -> `403 Forbidden`.
   - `GET /api/keys/{master_id}/secret` -> `403 Forbidden`.
   - `POST /api/keys/{master_id}/permissions` -> `400 Bad Request` (Master inherently holds full access to all groups).

---

## 3. Route Authorization Matrix

| Route | `public` | `Daughter` | `Master` | Scoping / Special Rules |
| :--- | :--- | :--- | :--- | :--- |
| `GET /health`, `/healthz` | `200` | `200` | `200` | Liveness probe. |
| `GET /ready`, `/readyz` | `200` / `503` | `200` / `503` | `200` / `503` | Bounded DB probe (`SELECT id ... LIMIT 1`), `MasterPin`, and `DnsCache::is_hydrated()`. |
| `GET /`, static fallback | `200` | `200` | `200` | Embedded vanilla WebUI assets; API calls still require `CANONICAL_V1`. |
| `GET /feed/v1/{token}/{leaf}`, `.../{tag}/{leaf}` | `200`/`304`/`403`/`404`/`429` | same | same | Requires active endpoint, allowed `bound_ips`, active owner with `can_export` on every linked `list_group`, and `require_exclusion_read_access` if exclusions are attached. |
| `GET /api/auth/me` | `401` | `200` | `200` | Returns caller identity, tier, `bound_ips`, and permission rows. |
| `GET`/`POST /api/keys`, `PUT`/`PATCH`/`DELETE /api/keys/{id}`, `rotate`, `rotate-secret`, `secret`, `permissions` | `401` | `403` | `200`/`201` | Master-only key & RBAC lifecycle (`DELETE` with owned endpoints requires `?reassign_to=<uuid>` else `409`). |
| `GET /api/groups` | `401` | `200` (granted) | `200` (all) | Daughter sees groups with `can_manage_sources` or `can_export`. |
| `POST /api/groups`, `PUT`/`DELETE /api/groups/{id}` | `401` | `403` | `200`/`201` | Master-only group lifecycle. |
| `GET /api/groups/{id}`, `GET /api/groups/{id}/sources`, `GET /api/sources/{id}` | `401` | `200` / `403` | `200` / `404` | Visible if Master or holds `can_manage_sources` or `can_export` on the group. |
| `POST /api/sources/test-fetch` | `401` | `200` / `403` | `200` | Requires Master or `can_manage_sources` on at least one group. |
| `POST /api/groups/{id}/refresh`, `POST /api/groups/{id}/sources`, `PUT`/`DELETE /api/sources/{id}`, `POST /api/sources/{id}/refresh` | `401` | `200`/`201`/`403` | `200`/`201`/`404` | Requires Master or `can_manage_sources` on the owning `list_group`. |
| `GET /api/exclusions` | `401` | `200` | `200` | Any active key may list exclusion groups (non-secret metadata). |
| `GET /api/exclusions/{id}`, `.../sources`, `GET /api/exclusion-sources/{id}`, `.../entries` | `401` | `200` / `403` | `200` / `404` | Master or Daughter holding at least one group grant (`require_exclusion_read_access`). |
| `POST`/`PUT`/`DELETE`/`refresh` on exclusions, exclusion sources, and exclusion entries | `401` | `403` | `200`/`201`/`404` | Master-only exclusion mutations. |
| `GET /api/endpoints` | `401` | `200` (owned & visible) | `200` (all) | Daughter lists only endpoints where `owner_key_id == caller.id` and all linked groups remain visible (`links.fully_visible`). |
| `POST /api/endpoints` | `401` | `201` / `403` | `201` | Requires Master or `can_export` on every referenced `list_group`. |
| `GET`/`PUT`/`PATCH`/`DELETE /api/endpoints/{id}`, `rotate`, `preview` | `401` | `200` / `403` | `200` / `404` | Owner or Master (`validate_export_group_ids` re-checked on group reassignment). |
| `PUT /api/endpoints/{id}/owner` | `401` | `403` | `200` | Master-only endpoint ownership transfer. |
| `GET /api/sync-logs` | `401` | `200` (visible) | `200` (all) | Daughter filtered to groups with `can_manage_sources` or `can_export`. |
| `GET /api/settings`, `GET /api/audit-logs` | `401` | `403` | `200` | Master-only runtime settings (redacted) and paginated audit trail. |

---

## 4. Precedence, Uniform Denial & Live Feed Re-Verification

1. **Permission model**: Each `(api_key_id, list_group_id)` row in `api_key_permissions` carries two orthogonal flags: `can_manage_sources` (add/edit/delete/refresh sources and trigger group refreshes) and `can_export` (create/update/serve export endpoints containing the group).
2. **No existence oracle for Daughters**: Scoped lookups for Daughter sources and endpoints return uniform denial responses so missing IDs and out-of-scope IDs produce identical error bodies.
3. **Real-time owner re-verification on `/feed/v1/*`**: `verify_endpoint_owner_permissions()` checks on every pull that the endpoint's `owner_key_id` still exists, has `is_active = true`, is either `Master` or still holds `can_export = true` on every linked `list_group`, and still satisfies `require_exclusion_read_access` whenever exclusions are attached. Revoking a key or permission immediately blocks feed delivery with `403 Forbidden`.
4. **Atomic audit logging**: Configuration writes and their corresponding `audit_logs` inserts commit inside the same database transaction.
