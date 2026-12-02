---
name: use-dns-list
description: Operate and configure simply_dns_list via its CANONICAL_V1 HMAC-SHA256 admin API, manage list groups, sources, dry-run test-fetch, exclusions, and tokenized /feed/v1/* endpoints, and configure all 11 downstream DNS and proxy formats.
---

# Using `simply_dns_list`

Last Update: 2026-12-02

`simply_dns_list` ingests upstream DNS blocklists and allowlists, stores compressed Last-Known-Good
snapshots hydrated into RAM at startup (`PORT=3005`), applies exclusions, and serves 11 tokenized
feed formats at `/feed/v1/<token_secret>/...`.

## Network & Security Boundary

In the planned Docker ecosystem, `ext` serves containers with Internet access and `isolate`
serves containers without Internet access. Attach `simply_dns_list` only to `ext` for its
upstream fetches. Requests from isolated resolvers, proxies, or `simply_ip_sync` will cross
the gateway through firewall `FORWARD` rules managed by `simply_fw_rules_manager`.
Compose publishes no host port and requires `DNS_LIST_ENCRYPTION_KEY`. Route feeds through a TLS
proxy and restrict `/api/*` and the dashboard to operators. Replace incoming forwarding headers at
the proxy and configure `TRUSTED_PROXIES` for its address. Avoid feed tokens in proxy logs.
On first boot, generated Master credentials go to `MASTER_BOOTSTRAP_FILE`
(`data/master-bootstrap.json` by default). Move them to a secret store and remove the bootstrap file
after readiness. The service stores a digest for feed lookup and seals the recoverable URL token.

- **Probes (unauthenticated):** `GET /health`, `GET /healthz` (liveness), `GET /ready`,
  `GET /readyz` (readiness: DB reachable + `MasterPin` pinned + `DnsCache` hydrated).

## `CANONICAL_V1` HMAC-SHA256 Signing (`OriginalUri`)

Every `/api/*` request requires `X-API-Key`, `X-Timestamp`, and `X-Signature-256` (`sha256=<hex>`),
computed over `METHOD\nTARGET\nTIMESTAMP\nRAW_BODY` (`±300s` default window, single-use anti-replay
cache in `src/replay.rs`, max body `8 MiB`). `TARGET` is `OriginalUri` (full path + query string
as received by the backend router).

The signature remains consumed after a `5xx`. After a failed or interrupted mutation, use fresh
signed reads to verify current state and consult the Master audit log before deciding whether to
send a new mutation. A fresh endpoint read returns the current token after an ambiguous rotation.
The dashboard and API return credentials through responses with `Cache-Control: no-store` where
applicable. Successful feed `200` and `304` responses permit private revalidation.

```bash
sign_and_call() {
  local base="$1" method="$2" target="$3" api_key="$4" secret="$5" body="${6:-}"
  local ts sig message
  ts=$(date -u +%s)
  message="${method}
${target}
${ts}
${body}"
  sig="sha256=$(printf '%s' "$message" | openssl dgst -sha256 -hmac "$secret" | awk '{print $2}')"
  curl -fsS -X "$method" "${base}${target}" \
    -H "X-API-Key: ${api_key}" \
    -H "X-Timestamp: ${ts}" \
    -H "X-Signature-256: ${sig}" \
    ${body:+-H "Content-Type: application/json" --data-binary "$body"}
}
```

## RBAC Matrix: Master vs Daughter Keys vs Feed Tokens

| Capability | Master Key | Daughter Key | Feed Token (`token_secret`) |
| :--- | :--- | :--- | :--- |
| `GET /api/auth/me` | Yes (`is_master: true`) | Yes (`is_master: false`) | No |
| `GET/POST/PUT/PATCH/DELETE /api/keys*`, rotate, secret, permissions | Yes | `403 Forbidden` | No |
| `POST/PUT/DELETE /api/groups*` | Yes | `403 Forbidden` | No |
| `GET /api/groups`, `GET /api/groups/{id}`, `GET /api/groups/{id}/sources`, `GET /api/sources/{id}` | All groups | Granted groups (`can_manage_sources` or `can_export`) | No |
| `POST /api/sources/test-fetch` | Yes | Requires `can_manage_sources` on >= 1 group | No |
| `POST /api/groups/{id}/sources`, `PUT/DELETE /api/sources/{id}`, `POST /api/groups/{id}/refresh`, `POST /api/sources/{id}/refresh` | Yes | Requires `can_manage_sources` on target group | No |
| `GET /api/exclusions*`, `GET /api/exclusion-sources/{id}` | Yes | List groups. Details, entries, and remote exclusion sources require a source-management or export grant on at least one group. | No |
| `POST/PUT/DELETE /api/exclusions*`, entries, sources, `/api/exclusion-sources/*`, refresh | Yes | `403 Forbidden` | No |
| `POST /api/endpoints` | Any `group_ids` | Requires `can_export` on every `group_id` | No |
| `GET/PUT/DELETE /api/endpoints/{id}`, `rotate`, `preview` | All endpoints | Own endpoints only | No |
| `PUT /api/endpoints/{id}/owner` | Yes | `403 Forbidden` | No |
| `GET /api/sync-logs` | All logs | Scoped to visible groups | No |
| `GET /api/settings`, `GET /api/audit-logs` | Yes | `403 Forbidden` | No |
| `GET /feed/v1/{token_secret}/*` | Unauthenticated | Unauthenticated | Yes (URL token + `bound_ips` + live owner `can_export`) |

For a Daughter, missing and inaccessible source or endpoint IDs return the same `403` envelope.
Only the Master manages keys and delegates group grants.

## API Cookbook (`#[serde(deny_unknown_fields)]`)

### 1. Create a List Group (`POST /api/groups`)

```json
{
  "name": "core-threat-lists",
  "description": "Hourly malware and tracker blocklists",
  "refresh_interval_seconds": 3600,
  "is_active": true
}
```

### 2. Dry-Run a Source Before Saving (`POST /api/sources/test-fetch`)

```json
{
  "source_url": "https://feeds.example.org/threatlist.txt",
  "parser_mode": "AUTO",
  "user_agent": "simply_dns_list/1.0",
  "outbound_headers": {"Accept": "text/plain"}
}
```

Or test inline content without outbound network I/O:

```json
{
  "manual_content": "||ads.example.com^\n||tracker.example.org^\n",
  "parser_mode": "ADBLOCK"
}
```

### 3. Add Remote & Manual Sources (`POST /api/groups/{group_id}/sources`)

Remote URL (`AUTO` mode detects `CONTROLD`, `JSON`, `CSV`, `RPZ`, `ADBLOCK`, `DNSMASQ`, `UNBOUND`, `HOSTS`, `WILDCARD`, `URLS`, `DOMAINS`):

```json
{
  "name": "example-threat-feed",
  "source_kind": "REMOTE_URL",
  "source_url": "https://feeds.example.org/blocklist.txt.gz",
  "parser_mode": "AUTO",
  "is_active": true
}
```

Control D Custom Rules Folder JSON (`CONTROLD` — ingests active `do == 0`, `status != 0` rules as wildcards):

```json
{
  "name": "example-controld-folder",
  "source_kind": "REMOTE_URL",
  "source_url": "https://feeds.example.org/controld-folder.json",
  "parser_mode": "CONTROLD",
  "is_active": true
}
```

Inline manual source (`MANUAL` — parsed and hydrated into `DnsCache` immediately):

```json
{
  "name": "custom-manual-blocks",
  "source_kind": "MANUAL",
  "manual_content": "bad.example.com\n*.telemetry.example.net\n",
  "parser_mode": "AUTO",
  "is_active": true
}
```

Trigger an immediate sync: `POST /api/groups/{group_id}/refresh` or `POST /api/sources/{source_id}/refresh`.

Remote source URLs, `outbound_headers` and `user_agent` are write-only. Source reads expose presence
flags. Leave settings out of edits to preserve them. Submit `outbound_headers: {}` to clear saved
headers or `user_agent: ""` to clear the dedicated User-Agent. Replace or clear saved values before
changing the origin. Keep credentials out of parser options. URL userinfo is rejected and the
complete validated URL is sealed, including any path or query credentials. Exclusion source URLs
are also write-only. Inline lists fit within the 8 MiB signed JSON envelope on all three backends.

### 4. Create Exclusions, Remote Allowlist Sources & Bulk-Add Domains

Create an exclusion group (`POST /api/exclusions`):

```json
{
  "name": "global-allowlist",
  "description": "Critical domains never blocked by any endpoint",
  "is_global": true,
  "refresh_interval_seconds": 3600
}
```

Attach one or more remote allowlist sources (`POST /api/exclusions/{id}/sources`) and refresh individually via `POST /api/exclusion-sources/{source_id}/refresh` (or refresh all sources in the group via `POST /api/exclusions/{id}/refresh`; Last-Known-Good snapshots in `exclusion_source_snapshots` are preserved on upstream failures):

```json
{
  "name": "partner-allowlist",
  "source_url": "https://feeds.example.org/allowlist.txt",
  "parser_mode": "AUTO",
  "auth_header_name": "Authorization",
  "auth_header_value": "Bearer example-placeholder-token",
  "is_active": true
}
```

In remote allowlists, `example.com` allows the apex alone and `*.example.com` allows the apex and all descendants. Existing snapshots retain the scope encoded in each entry. To keep subtree coverage for a previously bare entry, add the wildcard prefix upstream and refresh.

Bulk-add manual exclusion domains (`POST /api/exclusions/{id}/entries`; `match_subdomains` or alias `is_wildcard` defaults to `true`, and `*.domain` forces `true`):

```json
{
  "domains": [
    "cdn.example.com",
    "*.auth.example.org"
  ],
  "match_subdomains": true,
  "comment": "Core infrastructure allowlist"
}
```

### 5. Create Export Endpoint, Preview & Rotate Token

Create (`POST /api/endpoints`):

```json
{
  "name": "opnsense-main",
  "description": "Primary resolver blocklist feed",
  "default_format": "onlydomains",
  "dedupe_subdomains_on_plain": false,
  "include_header_comments": true,
  "bound_ips": "192.0.2.0/24, 2001:db8::/32",
  "is_active": true,
  "group_ids": ["<list-group-uuid>"],
  "exclusion_group_ids": []
}
```

- Preview any format before deploying: `GET /api/endpoints/{id}/preview?format=rpz&limit=50`
- Rotate URL secret immediately (invalidates previous URL): `POST /api/endpoints/{id}/rotate`

---

## Downstream Consumer Cookbooks (All 11 Formats)

All `/feed/v1/*` routes support `ETag` (`If-None-Match`), RFC 7231 `Last-Modified` (`If-Modified-Since` evaluated when `If-None-Match` is absent -> `304 Not Modified`), `Vary: Accept-Encoding`, `Cache-Control: private, no-cache`, pre-compressed RAM `gzip` delivery when `Accept-Encoding` permits `gzip` (respecting `gzip;q=0`; never double-gzipping `squidguard`), and enforce `RateLimiter` (`15` requests per `120s` per `(client_ip, endpoint_id, format)` by default). Replace `<token>` with `token_secret` and `dns-list.example.test` with your instance host.

The `adblock` (`@@||domain^`), `dnsmasq`, `rpz`, `unbound`, and `controld` formats emit native exceptions for excluded children beneath retained recursive blocks. `hosts` always retains explicit non-excluded subdomains regardless of `dedupe_subdomains_on_plain`. `onlydomains` and `wildcard` retain blocked parents in `list.txt` and provide:
- **Cas B (companion exceptions):** `GET /feed/v1/<token>/<format>/exceptions.txt` (or `/feed/v1/<token>/exceptions.txt` when the endpoint default is `onlydomains` or `wildcard`; `404` on other formats after `403` checks).
- **Cas C (standalone mode):** `?mode=standalone` (`onlydomains` omits the blocked parent; `wildcard` drops `*.parent` and retains the bare apex `parent`; `400` on other formats or invalid `mode` values). Wildcard and Squid formats remove ancestors that cover exclusions before folding safe subdomains.

### 1. OPNsense (`Services > Unbound DNS > Blocklist`) — `onlydomains`

- URL: `https://dns-list.example.test/feed/v1/<token>/onlydomains/list.txt` (or `?mode=standalone` to drop blocked ancestors covering exclusions; companion allowlist at `/feed/v1/<token>/onlydomains/exceptions.txt`).
- Navigate to **Services > Unbound DNS > Blocklist**, enable DNSBL, and add the URL under **Lists** (or custom blocklist URLs). OPNsense Unbound DNSBL consumes one bare domain per line.

### 2. Control D Custom Rules Folder — `controld`

- Download `https://dns-list.example.test/feed/v1/<token>/controld/list.json`.
- In the Control D Dashboard, open **Profiles > Custom Rules > Folders** and choose **Upload Folder**
  (or **Import Folder**) from the root Rules menu. Upload the downloaded JSON, or synchronize the
  rules through the Control D API.
- The `rules` array holds enabled blocks (`"do": 0, "status": 1`) and applicable enabled
  bypasses (`"do": 1, "status": 1`).

### 3. AdGuard Home / uBlock Origin (`DNS Blocklists`) — `adblock`

- URL: `https://dns-list.example.test/feed/v1/<token>/adblock/list.txt`
- In AdGuard Home **Filters > DNS blocklists > Add blocklist > Add a custom list** (or uBlock Origin **Filter lists > Custom > Import**), paste the URL. Output begins with `[Adblock Plus]`, `!` metadata headers, and `||ads.example.com^` rules.

### 4. Pi-hole (`Adlists`) — `onlydomains` or `hosts`

- URL (recommended): `https://dns-list.example.test/feed/v1/<token>/onlydomains/list.txt`
- Alternative (`hosts`): `https://dns-list.example.test/feed/v1/<token>/hosts/list.txt`
- Add under **Adlists > Address**, then run `pihole -g` to update Gravity.

### 5. dnsmasq / OpenWrt — `dnsmasq`

- URL: `https://dns-list.example.test/feed/v1/<token>/dnsmasq/list.txt`
- Fetch atomically into `/etc/dnsmasq.d/simply_dns_list.conf` (outputs `local=/ads.example.com/`):
  ```sh
  curl -fsS "https://dns-list.example.test/feed/v1/<token>/dnsmasq/list.txt" \
    -o /etc/dnsmasq.d/simply_dns_list.conf.tmp \
    && mv /etc/dnsmasq.d/simply_dns_list.conf.tmp /etc/dnsmasq.d/simply_dns_list.conf \
    && dnsmasq --test && systemctl reload dnsmasq
  ```

### 6. Unbound (`local-zone` include) — `unbound`

- URL: `https://dns-list.example.test/feed/v1/<token>/unbound/list.txt`
- Fetch into `/etc/unbound/unbound.conf.d/simply_dns_list.conf` (outputs `local-zone: "ads.example.com." always_nxdomain`):
  ```sh
  curl -fsS "https://dns-list.example.test/feed/v1/<token>/unbound/list.txt" \
    -o /etc/unbound/unbound.conf.d/simply_dns_list.conf.tmp \
    && mv /etc/unbound/unbound.conf.d/simply_dns_list.conf.tmp /etc/unbound/unbound.conf.d/simply_dns_list.conf \
    && unbound-checkconf && systemctl reload unbound
  ```

### 7. BIND9 / Knot Resolver / PowerDNS Recursor (`RPZ`) — `rpz`

- URL: `https://dns-list.example.test/feed/v1/<token>/rpz/list.txt`
- Outputs an RFC-compliant RPZ zone with `$TTL 3600`, `@ SOA localhost. root.localhost. <serial> ...`, `NS localhost.`, and `ads.example.com CNAME .` + `*.ads.example.com CNAME .`:
  ```sh
  curl -fsS "https://dns-list.example.test/feed/v1/<token>/rpz/list.txt" \
    -o /etc/bind/db.rpz.simply.tmp \
    && named-checkzone rpz.example.test /etc/bind/db.rpz.simply.tmp \
    && mv /etc/bind/db.rpz.simply.tmp /etc/bind/db.rpz.simply \
    && rndc reload rpz.example.test
  ```

### 8. Wildcard Consumers — `wildcard`

- URL: `https://dns-list.example.test/feed/v1/<token>/wildcard/list.txt` (companion `/feed/v1/<token>/wildcard/exceptions.txt`, or `?mode=standalone` to drop `*.parent` while keeping bare apex `parent` and safe children).
- Outputs `*.ads.example.com` (one per line, subdomain-deduplicated) for wildcard-matching DNS filters and custom gateway scripts:
  ```sh
  curl -fsS -H 'If-None-Match: "<previous-etag>"' \
    "https://dns-list.example.test/feed/v1/<token>/wildcard/list.txt"
  ```


### 9. OPNsense Squid Remote ACLs — `squid`

- Add `https://dns-list.example.test/feed/v1/<token>/squid/list.acl` under **Services > Web Proxy > Administration > Remote Access Control Lists**.
- Download the ACL and apply the proxy configuration. The list is one bare FQDN per line.

### 10. Squid destination domains and TLS server names — `squiddot`

Download `https://dns-list.example.test/feed/v1/<token>/squiddot/list.acl` to a file
readable by Squid. Reference that file from `squid.conf`.

```conf
acl blocked_destinations dstdomain "/etc/squid/blocklist.acl"
acl blocked_server_names ssl::server_name "/etc/squid/blocklist.acl"
```

The `ssl::server_name` ACL requires a Squid build with TLS support. A `squid` URL with
`?leading_dot=true` also emits leading-dot ACLs.

### 11. SquidGuard category archive — `squidguard`

- Download `https://dns-list.example.test/feed/v1/<token>/squidguard/list.tar.gz` and unpack it in the SquidGuard database directory.
- The archive contains one `<banlist-slug>/domains` member per linked active `ListSource` (disambiguated on collision, falling back to `blocklist/domains`). Point each destination category’s `domainlist` at its `<banlist-slug>/domains` file and rebuild the SquidGuard database.
- Set `"min_domains"` in remote source parser settings to keep the last valid snapshot if a category feed falls below its required count after public suffix filtering.
