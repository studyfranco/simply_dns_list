# Simply DNS List Goals

Last Update: 2026-12-02

## Mission and Architecture

`simply_dns_list` is a standalone DNS blocklist ingestion, exclusion/allowlist filtering, and
multi-format tokenized feed exporter daemon written in Rust (`PORT=3005`, `BIND_HOST=0.0.0.0`).
It fetches upstream DNS blocklists and remote allowlists over HTTP/HTTPS, rejects HTML error or
anti-bot challenge pages, parses 12 feed syntaxes (`AUTO`, `DOMAINS`, `WILDCARD`, `HOSTS`,
`ADBLOCK`, `DNSMASQ`, `RPZ`, `UNBOUND`, `URLS`, `CSV`, `JSON`, `CONTROLD`), persists compressed
Last-Known-Good `source_snapshots`, `exclusion_snapshots`, and `exclusion_source_snapshots` in
SQLite/PostgreSQL/MySQL, and hydrates them into an in-memory `DnsCache` at startup so `/ready`
and `/feed/v1/*` serve immediately with zero upstream network wait.

When an upstream source is unreachable, returns a non-success status, serves an HTML challenge
page, falls below a configured `min_domains` floor, or drops from a non-zero Last-Known-Good
snapshot to zero domains, `simply_dns_list` preserves the persisted Last-Known-Good snapshot and
records a `DEGRADED` run in `sync_logs`.
Export endpoints combine selected `list_groups` with global and per-endpoint `exclusion_groups`
(manual entries plus legacy and multi-source `exclusion_sources`), apply format-aware subdomain
deduplication, and render 11 canonical output formats (`onlydomains`, `wildcard`, `adblock`,
`dnsmasq`, `rpz`, `hosts`, `unbound`, `controld`, `squid`, `squiddot`, `squidguard` with
banlist-slug `<ListSource>` categories), companion `exceptions.txt`, and `?mode=standalone`
variants. Responses serve pre-compressed `gzip` RAM payloads (`Vary: Accept-Encoding`),
deterministic SHA-256 `ETag`s, and RFC 7231 `Last-Modified` validators (`If-None-Match` ->
`If-Modified-Since` `304 Not Modified`), plus optional atomic local Squid-family file publication
when `EXPORT_DIR` is configured.

## Explicit Non-Goals

- **Not a DNS resolver:** `simply_dns_list` does not act as an authoritative or recursive DNS
  server and never listens on UDP/TCP port 53. Downstream resolvers and DNS firewalls poll its
  HTTP/HTTPS `/feed/v1/*` endpoints.
- **No direct host firewall mutation:** `simply_dns_list` never modifies host `nftables`, `pf`, or
  `iptables` rules directly (firewall orchestration belongs to `simply_fw_rules_manager` and
  `simply_hook_executor`).
- **Not an IP/CIDR blocklist manager:** IPv4/IPv6 network aggregation and reputation storage belong
  to `simply_ip_vault`, `simply_ip_sync`, and `simply_ip_exporter`.

## Ecosystem Role

`simply_dns_list` complements the IP-layer `simply_*` pipeline (`simply_ip_vault`,
`simply_ip_sync`, `simply_ip_exporter`, `simply_fw_rules_manager`, `simply_hook_executor`,
`simply_white_list`) by owning domain-level blocklists, allowlists, and resolver-specific exports:

```
  Upstream Blocklists & Allowlists (https://feeds.example.org/*)
                    │  (outbound HTTP/HTTPS via `ext`)
                    ▼
             simply_dns_list  (:3005)
     ┌──────────────┴──────────────┐
     ▼                             ▼
  Database                    In-Memory DnsCache
  (config + LKG snapshots)    (default feed + on-demand formats + ETags)
                                   │
          GET /feed/v1/<token>/*   │  (isolated clients via gateway)
                                   ▼
  OPNsense Unbound · Control D · Squid / SquidGuard · AdGuard Home · Pi-hole · dnsmasq · BIND9 RPZ
```

## Network Boundary (`ext` vs `isolate`)

The planned Docker ecosystem puts containers with Internet access on `ext` and containers
without Internet access on `isolate`. Attach `simply_dns_list` only to `ext` for upstream
blocklist and allowlist fetches. Cross-network connections from isolated resolvers, proxies,
or `simply_ip_sync` will pass through gateway firewall `FORWARD` rules managed by
`simply_fw_rules_manager`. Compose publishes no host port. Terminate feed traffic at a TLS reverse
proxy and restrict dashboard and admin API access separately. Configure `TRUSTED_PROXIES` and have
the proxy replace client-supplied forwarding headers. Apply `bound_ips` to keys and endpoints.

## Security Invariants

- **`CANONICAL_V1` HMAC-SHA256 & Anti-Replay:** Every `/api/*` request requires `X-API-Key`,
  `X-Timestamp`, and `X-Signature-256` (`sha256=<hex>`) signed over
  `METHOD\nTARGET\nTIMESTAMP\nRAW_BODY` using Axum `OriginalUri`, verified in constant time inside
  `±300s` (`SIGNATURE_MAX_AGE_SECONDS`) with single-use replay protection (`src/replay.rs`) and
  `MAX_REQUEST_BODY_BYTES = 8 MiB`. Verified signatures stay consumed after handler errors.
- **`MasterPin` & `SecretCipher`:** Exactly one `is_master = true` API key is enforced via the
  generated `master_marker` column and unique index `idx_api_keys_master_marker`, pinned at boot
  by `MasterPin`. Per-key HMAC signing secrets are sealed at rest with XChaCha20-Poly1305
  (`DNS_LIST_ENCRYPTION_KEY`, `v1.xchacha20poly1305.*`) and validated at boot with a canary check.
  The same cipher protects upstream settings and recoverable feed tokens. Compose requires the key.
- **SSRF Redirect Guard:** `validate_feed_url` and `fetch_remote_bytes` validate `http`/`https`
  schemes, resolve DNS prior to connecting, reject loopback, RFC 1918, link-local, CGNAT,
  documentation, and multicast/reserved IP ranges (unless test-only
  `ALLOW_PRIVATE_FEED_TARGETS=true`), re-validate up to 5 redirect hops, block HTTPS-to-HTTP
  downgrades, and strip sensitive auth headers cross-origin.
- **Bounded Decompression:** Streaming downloads and `.gz`, `.bz2`, `.zip`, and TAR decompression
  enforce `MAX_DECOMPRESSED_BYTES` (default `64 MiB` / `67_108_864` bytes) mid-stream while
  skipping descriptive TAR documentation files after archive safety screening.
- **Compiler, SQL & Zero-Ignore Audit Policy:** `edition = "2024"`, `unsafe_code = "forbid"`,
  100% SeaORM with zero raw application SQL (except `"SELECT 1"`), `time` `0.3` UTC exclusively
  (zero `chrono`), and `cargo audit --deny warnings` with zero advisory ignores.

## Placeholder and Data Hygiene Policy

First-party source, documentation, examples, tests, Compose files, and skills use RFC 2606 reserved
domains (`example.com`, `example.org`, `example.net`, `.test`, `.invalid`, `.example`, `localhost`),
RFC 5737 / RFC 3849 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`2001:db8::/32`), and loopback addresses (`127.0.0.1`, `::1`). Real upstream domains, private
infrastructure hostnames, and live credentials are strictly forbidden.

See [use-dns-list](../../.agents/skills/use-dns-list/SKILL.md) for the operational agent skill and
ready-to-run API / downstream consumer cookbooks.
