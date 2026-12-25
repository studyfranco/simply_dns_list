# simply_dns_list

See [docs/INDEX.md](docs/INDEX.md) for the indexed documentation map and [docs/specs/GOALS.md](docs/specs/GOALS.md)
for the mission, security invariants, and `ext`/`isolate` network boundary. See
[use-dns-list](.agents/skills/use-dns-list/SKILL.md) for the operational agent skill and downstream
resolver cookbooks.

A high-assurance DNS blocklist aggregator, exclusion engine, and multi-format tokenized feed
exporter written in Rust (`Axum` + `SeaORM` + `tokio`), listening on port `3005` by default.

![simply_dns_list architecture and ext/isolate network flow](docs/assets/architecture.svg)

## Contents

- [Features](#features)
- [Documentation](#documentation)
- [Quickstart](#quickstart)
- [Configuration](#configuration)
- [Downstream Consumer Overview](#downstream-consumer-overview)
- [Testing & Pre-Push Parity](#testing--pre-push-parity)
- [License](#license)

## Features

- **12 Parser Modes (`AUTO` + Explicit):** Automatically detects or explicitly parses `DOMAINS`,
  `WILDCARD`, `HOSTS`, `ADBLOCK`, `DNSMASQ`, `RPZ`, `UNBOUND`, `URLS`, `CSV` (header-aware, ignoring
  metadata reference columns), `JSON` / `JSONL`, and `CONTROLD` Custom Rules Folders.
- **HTML & Challenge-Page Guard:** Rejects HTML/XML error pages and anti-bot challenge responses
  before domain extraction.
- **SSRF Guard & Bounded Decompression:** Validates schemes (`http`/`https`), blocks private/loopback/
  CGNAT/reserved/documentation targets across DNS and up to 5 redirect hops, blocks HTTPS-to-HTTP
  downgrades, strips auth headers cross-origin, and enforces `MAX_DECOMPRESSED_BYTES` across plain,
  `.gz`, `.bz2`, `.zip`, and TAR payloads.
- **Last-Known-Good Snapshots:** Persists compressed `source_snapshots`, `exclusion_snapshots`,
  and `exclusion_source_snapshots` in SQLite/PostgreSQL/MySQL and hydrates them into RAM
  (`DnsCache`) at startup; upstream outages or rejected refreshes retain the previous snapshot and
  log `DEGRADED`. Set `min_domains` in a source’s parser configuration to require a minimum count
  after public suffix filtering.
- **Exclusions & 11 Output Formats:** Applies global and per-endpoint allowlists (manual entries
  with `match_subdomains`/`is_wildcard`, legacy group URLs, and multi-source `exclusion_sources`),
  performs format-aware subdomain deduplication, renders `onlydomains`, `wildcard`, `adblock`,
  `dnsmasq`, `rpz`, `hosts`, `unbound`, `controld`, `squid`, `squiddot`, and `squidguard` (plus
  companion `exceptions.txt` and `?mode=standalone` variants for `onlydomains` and `wildcard`), and
  serves pre-compressed `gzip` RAM payloads with `ETag`, `Last-Modified`, and `Vary: Accept-Encoding`.
- **Security & RBAC:** `CANONICAL_V1` HMAC-SHA256 admin API (`/api/*`) with `OriginalUri` signing,
  single-use replay protection, `MasterPin`, XChaCha20-Poly1305 secret sealing
  (`DNS_LIST_ENCRYPTION_KEY`), `bound_ips` ACLs, Daughter per-group grants, and tokenized
  `/feed/v1/*` rate limiting.
- **Zero-Build Vanilla WebUI:** Embedded KDE Plasma Breeze Dark dashboard served from `static/`
  with reverse-proxy subpath override support (`API Base Path Override`).

## Documentation

- [docs/INDEX.md](docs/INDEX.md) — Central documentation index organized by role.
- [docs/specs/GOALS.md](docs/specs/GOALS.md) — Mission, non-goals, ecosystem role, `ext`/`isolate` boundary, security invariants.
- [docs/specs/FEATURES.md](docs/specs/FEATURES.md) — Formal functional requirements (`REQ-001`..`REQ-024`) and Gherkin scenarios.
- [AGENT.MD](AGENT.MD) — Architecture, directory layout, Rust/Clippy/SeaORM/UX/audit rules.
- [docs/contracts/API_REFERENCE.md](docs/contracts/API_REFERENCE.md) — Exact HTTP routes, `CANONICAL_V1` signing, DTO payloads, and error codes.
- [docs/contracts/SCHEMA.MD](docs/contracts/SCHEMA.MD) — All 15 normalized SeaORM database tables, indexes, and SQLite PRAGMAs.
- [docs/contracts/UI_CONTRACT.md](docs/contracts/UI_CONTRACT.md) — Stable WebUI selector contract (`#id` / `[data-*]`) and browser journeys.
- [.agents/skills/use-dns-list/SKILL.md](.agents/skills/use-dns-list/SKILL.md) — Agent skill and complete cookbooks.
- [LICENSE](LICENSE) — GNU General Public License v3.0.

## Quickstart

### Local (`cargo run`)

```sh
cargo run
# Listens on 0.0.0.0:3005 by default.
# On first boot, generated Master credentials go to data/master-bootstrap.json.
```

The bootstrap file contains the Master `api_key` and `signing_secret` and is created with
mode `0600` on Unix. Set `MASTER_BOOTSTRAP_FILE` to change its location. Copy both values
to your secret store and remove the file after the service becomes ready. Providing both
`INITIAL_MASTER_KEY` and `INITIAL_MASTER_SECRET` skips the bootstrap file. Startup logs
omit both values.

### Docker Compose

Compose attaches only to `ext`, the shared Docker network for Internet access, and publishes no host port.
The container image is rootless-compatible (no hardcoded `USER` in `Dockerfile`) and runs via the `user:`
setting in `docker-compose.yml` (`${SIMPLY_UID:-10001}:${SIMPLY_GID:-10001}` by default). Prepare the
bind-mounted `data/` directory and the required encryption key file with permissions that let this
identity write data and read the key. Preserve any existing database before changing ownership.

```sh
docker network inspect ext >/dev/null 2>&1 || docker network create ext
mkdir -p data secrets
(umask 077 && set -C && openssl rand -hex 32 > secrets/dns-list-encryption-key)
sudo chown -R 10001:10001 data
sudo chown 10001:10001 secrets/dns-list-encryption-key
docker compose up -d --build
```

For a standalone container, supply the key through the `DNS_LIST_ENCRYPTION_KEY_FILE` setting
or mount it at `/run/secrets/dns_list_encryption_key`. The image requires encryption by default.

Terminate TLS at a reverse proxy on `ext`. Expose only the intended `/feed/v1/*` routes
to feed consumers and restrict the dashboard and `/api/*` to administrators. Configure
`TRUSTED_PROXIES` for the proxy peers. Strip inbound `X-Forwarded-For` and `X-Real-IP`
and regenerate them at the trusted proxy from the actual client connection. Omit feed
tokens and query strings from proxy access logs. For local-only host access, a Compose
override can publish `127.0.0.1:3005:3005`. Isolated resolvers, proxies and
`simply_ip_sync` on `isolate` reach the service via gateway firewall `FORWARD` rules managed by
`simply_fw_rules_manager`.

For a stripping proxy, leave `HTTP_MOUNT_PATH` and the dashboard's API Base Path Override
unset. For a preserving proxy at `/dns`, set `HTTP_MOUNT_PATH=/dns` and enter
`/dns/api` in the dashboard override. Sign the path the backend receives in either case.
Run one active daemon per database. The replay ledger and runtime caches live in that
process. Stop the old daemon before starting a migration.

On upgrade, startup protects existing feed tokens and upstream settings without changing
feed URLs. When an encryption key is configured, startup also reseals development envelopes.
Keep the key with database backups. Historical backups and database journals can contain
pre-upgrade values. Handle them as credentials and rotate exposed tokens or upstream secrets.

## Configuration

All environment variables support secret-file loading in strict precedence order:
1. `<VAR>_FILE` (file path, trimmed)
2. `/run/secrets/<var_lowercase>` (Docker/Kubernetes secret mount, trimmed)
3. `<VAR>` (direct environment variable)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite://data/simply_dns_list.db?mode=rwc` | SeaORM connection URL (`sqlite:`, `postgres://`, `mysql://`) |
| `BIND_HOST` / `HOST` | `0.0.0.0` | HTTP listen IP address |
| `PORT` | `3005` | HTTP listen port |
| `HTTP_MOUNT_PATH` | *(root)* | Backend path prefix when the proxy preserves it, such as `/dns` |
| `RUST_LOG` | `info` | `tracing-subscriber` log filter |
| `DNS_LIST_ENCRYPTION_KEY` | *(unset = `v1.plain.` dev mode)* | 64-hex-char (32-byte) XChaCha20-Poly1305 key for signing secrets, feed tokens and upstream credentials |
| `DNS_LIST_REQUIRE_ENCRYPTION` | `false` for the local binary, `true` in the image and Compose | Refuse startup without an encryption key |
| `MASTER_BOOTSTRAP_FILE` | `data/master-bootstrap.json` | Private local destination for generated Master credentials |
| `INITIAL_MASTER_KEY` | *(random 64 hex)* | Optional deterministic 64-hex-char bootstrap Master `X-API-Key` |
| `INITIAL_MASTER_SECRET` | *(random 64 hex)* | Optional deterministic 64-hex-char bootstrap Master signing secret (alias: `INITIAL_MASTER_SIGNING_SECRET`) |
| `BOOTSTRAP_SUBNET` | `0.0.0.0/0,::/0` | Initial `bound_ips` assigned to the bootstrap Master key |
| `TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy IPs, CIDRs, or hostnames allowed to supply `X-Forwarded-For` / `X-Real-IP` |
| `SIGNATURE_MAX_AGE_SECONDS` | `300` | `CANONICAL_V1` timestamp skew tolerance in seconds (`>= 1`) |
| `MAX_DECOMPRESSED_BYTES` | `67108864` | Maximum streamed/decompressed upstream feed size in bytes (`64 MiB`, min `1024`) |
| `FETCH_TIMEOUT_SECONDS` | `30` | Total outbound fetch deadline in seconds, including redirects and retries (`>= 1`) |
| `EXPORT_DIR` | *(unset)* | Directory for atomic local exports of active endpoints with a Squid-family default format |
| `SIMPLY_DNS_PROTECTED_SUFFIXES` | empty | Additional public or shared suffix apexes to exclude from compiled feeds, separated by commas or whitespace |
| `SYNC_LOG_RETENTION_DAYS` | `30` | Days to retain `sync_logs` rows (`0..=36500`, `0` disables) |
| `AUDIT_LOG_RETENTION_DAYS` | `90` | Days to retain `audit_logs` rows (`0..=36500`, `0` disables) |
| `RETENTION_SWEEP_SECONDS` | `3600` | Interval between indexed retention sweeps in batches of 500 (`1..=86400`) |
| `FEED_RATE_LIMIT_MAX_REQUESTS` | `15` | Burst requests permitted per rate-limit bucket on `/feed/v1/*` (clamped to `1..=1000`) |
| `FEED_RATE_LIMIT_WINDOW_SECONDS` | `120` | Sliding rate-limit window on `/feed/v1/*` in seconds (`>= 1`) |
| `SCHEDULER_TICK_SECONDS` | `15` | Background group/exclusion scheduler wake cadence in seconds (`>= 1`) |
| `ALLOW_PRIVATE_FEED_TARGETS` | `false` | Test-only opt-in (`1`/`true`/`yes`) permitting loopback/private feed URLs |

Direct startup also accepts `ENCRYPTION_KEY` and `REQUIRE_ENCRYPTION_KEY` as aliases for the prefixed settings.

The bundled ICANN Public Suffix List always protects public suffixes. Validated rules from the
system list add coverage. The container installs the system list from the `publicsuffix` package.

## Downstream Consumer Overview

Save the feed URL when you create an endpoint or rotate its token. The dashboard can copy
newly issued URLs until you reload the page or sign out. Endpoint reads return metadata only.

Every active endpoint serves all 11 formats at `/feed/v1/<token>/<format>/list.<ext>` and
`/feed/v1/<token>/<format>.<ext>`. The URL `/feed/v1/<token>/list.<ext>` uses the endpoint default
format or an explicit `?format=` override.

| Format Tag | Content-Type | Primary Consumers |
| :--- | :--- | :--- |
| `onlydomains` (`domains`) | `text/plain; charset=utf-8` | OPNsense Unbound DNS Blocklist, Pi-hole Adlists |
| `wildcard` | `text/plain; charset=utf-8` | Wildcard-pattern blocklist consumers (`*.ads.example.com`) |
| `adblock` (`abp`) | `text/plain; charset=utf-8` | AdGuard Home, uBlock Origin (`[Adblock Plus]` / `\|\|domain^`) |
| `dnsmasq` | `text/plain; charset=utf-8` | dnsmasq, OpenWrt (`local=/domain/`) |
| `rpz` | `text/plain; charset=utf-8` | BIND9, Knot Resolver, PowerDNS Recursor (`CNAME .` zone) |
| `hosts` | `text/plain; charset=utf-8` | `/etc/hosts` sinkholes, Pi-hole (`0.0.0.0 domain`) |
| `unbound` | `text/plain; charset=utf-8` | Unbound (`local-zone: "domain." always_nxdomain`) |
| `controld` | `application/json; charset=utf-8` | Control D Custom Rules Folder import (`{"group": ..., "rules": [...]}`) |
| `squid` | `text/plain; charset=utf-8` | OPNsense Squid Remote ACLs |
| `squiddot` | `text/plain; charset=utf-8` | Squid `dstdomain` and `ssl::server_name` |
| `squidguard` | `application/gzip` | SquidGuard UT1-style category import |

Download `/feed/v1/<token>/controld/list.json` to import a Control D Custom Rules Folder.
The advertised default feed path uses `list.json` for Control D, `list.acl` for Squid ACLs,
`list.tar.gz` for SquidGuard, and `list.txt` for the other formats. A `?format=` override must
match the path’s extension.
In the Control D Dashboard, open **Profiles > Custom Rules > Folders** and choose **Upload Folder**
(or **Import Folder**) from the root Rules menu. Upload the downloaded JSON. You can also synchronize
the rules through the Control D API. Folder JSON contains enabled block rules and any applicable
bypass rules.

Point OPNsense Squid Remote ACLs to `/feed/v1/<token>/squid/list.acl` for bare domains.
For a Squid config include, use `squiddot/list.acl` or `squid/list.acl?leading_dot=true`.
SquidGuard exports `squidguard/list.tar.gz` with one `<banlist-slug>/domains` member per
linked active `ListSource` (disambiguated on collision, falling back to `blocklist/domains`). Each
Squid list suppresses ancestors that cover exclusions and folds subdomains only after applying
those exclusions.

When `EXPORT_DIR` is set, recompilation creates the directory if needed and atomically
publishes each active endpoint’s Squid-family default as `<endpoint-slug>.acl` or
`<endpoint-slug>.tar.gz` with owner-only permissions. Remove obsolete files when retiring
or renaming an endpoint.

`adblock`, `dnsmasq`, `rpz`, `unbound`, and `controld` emit native exceptions for excluded
children beneath retained recursive blocks. `onlydomains` and `wildcard` retain blocked parents in
`list.txt` and expose a companion `/feed/v1/<token>[/<format>]/exceptions.txt` feed, or
`?mode=standalone` (`onlydomains` omits the blocked parent; `wildcard` drops `*.parent` and retains
the bare apex `parent`). `hosts` always retains explicit non-excluded subdomains even when
`dedupe_subdomains_on_plain` is enabled. RPZ preserves the
excluded FQDN's wildcard block when applicable and emits an apex-only passthrough (`domain CNAME
rpz-passthru.`). Adblock emits `@@||domain^`. dnsmasq, Unbound, and Control D keep the ancestor
block and emit a native zone-level exception for the excluded FQDN.

See [.agents/skills/use-dns-list/SKILL.md](.agents/skills/use-dns-list/SKILL.md) for full
copy-paste configuration examples for all 11 formats.

In remote allowlists, `example.com` allows the apex alone and `*.example.com` allows the apex and all descendants. Existing snapshots retain the scope encoded in each entry. To keep subtree coverage for a previously bare entry, add the wildcard prefix upstream and refresh.

The service omits protected ICANN public suffixes and wildcard-rule bases from compiled block
and allow rules. Remote allowlists remove protected suffixes before checking for empty or
shrunken updates. The service warns
at startup and uses its bundled ICANN list when a complete system list is unavailable.

## Testing & Pre-Push Parity

```sh
git config core.hooksPath .githooks
./scripts/verify_convergence.sh
./scripts/pre_push.sh
./scripts/test_e2e.sh
```

The hook, CI, Docker publishing and E2E all call `pre_push.sh`. It checks formatting,
Clippy and tests, zero-ignore audit and E2E shell syntax. Convergence exercises
the named authentication, authorization, credential, feed, retention, migration, release
and Forgejo contracts. It reports sibling revisions and compares available local
`simply_ip_sync` and `simply_ip_exporter` checkouts. Set `CONVERGENCE_REQUIRED_PEERS`
to a space-separated list to require specific checkouts.

E2E uses SQLite and Chromium or Google Chrome (`CHROMIUM_BIN` overrides the executable).
It exercises both proxy mounts and viewport sizes. CI supplies PostgreSQL and MySQL
test databases through `E2E_DATABASE_TEST_URLS`. For a local service-backed run, provide
one URL per line for disposable, empty test databases. The migration tests create and
remove application tables in these databases.
Set `CHROMIUM_NO_SANDBOX=1` for the local-fixture browser test when the runner lacks
Chromium sandbox support.

Release images build from `rust:slim` onto `docker-baseimages-debian:testing-minimal` (no base-image
`@sha256:` digests, no hardcoded `USER`) using `cargo build --release`.
The build context includes the manifest, source, assets and vendored patch (no `Cargo.lock`).
Run the shared gates and image builds before publishing.

## License

Licensed under the [GNU General Public License v3.0](LICENSE).

## Last Update
2026-12-25
