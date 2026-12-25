//! `CANONICAL_V1` authentication, anti-replay, `OriginalUri`, `MasterPin` single-master invariant,
//! Daughter key RBAC (`can_manage_sources`, `can_export`), live revocation, `bound_ips` +
//! `TRUSTED_PROXIES`, scoped rate-limiting, and 5-filter Audit Logs (`until <=` inclusive) tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use sea_orm::sea_query::{Alias, Index, Table};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ConnectionTrait, EntityTrait, PaginatorTrait};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use simply_dns_list::config::{RuntimeConfig, TrustedProxies, parse_trusted_proxies};
use simply_dns_list::crypto::{SecretCipher, canonical_v1_payload, compute_signature, sha256_hex};
use simply_dns_list::entities::{
    api_key, exclusion_group,
    prelude::{ApiKey, AuditLog, ExclusionGroup},
};
use simply_dns_list::master::{MasterPin, MasterPinError};
use simply_dns_list::state::AppState;
use simply_dns_list::{create_app, db, timestamps};

const MASTER_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const MASTER_SECRET: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const ENC_KEY: &str = "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";

struct RbacHarness {
    state: AppState,
    next_signed_at: AtomicI64,
    master_id: Uuid,
}

impl RbacHarness {
    async fn new(max_requests: u32, trusted_proxies_raw: &str) -> Self {
        let conn = db::connect("sqlite::memory:").await.expect("connect");
        db::run_migrations(&conn).await.expect("migrate");
        let cipher = Arc::new(SecretCipher::from_hex_key(ENC_KEY).expect("cipher"));
        let now = timestamps::now_utc();
        let master_id = Uuid::new_v4();

        api_key::ActiveModel {
            id: Set(master_id),
            name: Set("System Master".to_owned()),
            prefix: Set(MASTER_KEY[..8].to_owned()),
            key_hash: Set(sha256_hex(MASTER_KEY.as_bytes())),
            signing_secret_encrypted: Set(cipher.seal(MASTER_SECRET).expect("seal")),
            bound_ips: Set(None),
            is_master: Set(true),
            is_active: Set(true),
            parent_key_id: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&conn)
        .await
        .expect("insert master");

        let matchers = parse_trusted_proxies(trusted_proxies_raw).expect("parse trusted proxies");
        let cfg = RuntimeConfig {
            trusted_proxies: TrustedProxies::new(matchers),
            allow_private_feed_targets: true,
            feed_rate_limit_max_requests: max_requests,
            feed_rate_limit_window_seconds: 120,
            ..RuntimeConfig::default()
        };
        let state = AppState::new(conn, Arc::new(cfg), cipher).expect("outbound HTTP client");
        state
            .master_pin
            .pin_at_boot(&state.db)
            .await
            .expect("pin master");
        state
            .dns_cache
            .hydrate_from_db(&state.db, state.config.max_decompressed_bytes)
            .await
            .expect("hydrate");

        Self {
            state,
            master_id,
            next_signed_at: AtomicI64::new(time::OffsetDateTime::now_utc().unix_timestamp()),
        }
    }

    async fn signed_with_headers(
        &self,
        creds: (&str, &str),
        http_method: Method,
        uri: &str,
        body: Option<Value>,
        peer_ip: Ipv4Addr,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let (key, secret) = creds;
        let raw_bytes = match body {
            Some(val) => serde_json::to_vec(&val).expect("json bytes"),
            None => Vec::new(),
        };
        let ts = self
            .next_signed_at
            .fetch_sub(1, Ordering::Relaxed)
            .to_string();
        let payload = canonical_v1_payload(http_method.as_str(), uri, &ts, &raw_bytes);
        let sig = compute_signature(secret, &payload).expect("sign");

        let mut builder = Request::builder()
            .method(http_method)
            .uri(uri)
            .header("X-API-Key", key)
            .header("X-Timestamp", ts)
            .header("X-Signature-256", sig)
            .extension(ConnectInfo(SocketAddr::new(IpAddr::V4(peer_ip), 44_000)));
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        if !raw_bytes.is_empty() {
            builder = builder.header("Content-Type", "application/json");
        }

        self.send_raw(builder.body(Body::from(raw_bytes)).expect("request"))
            .await
    }

    async fn signed_with_peer(
        &self,
        creds: (&str, &str),
        http_method: Method,
        uri: &str,
        body: Option<Value>,
        peer_ip: Ipv4Addr,
        xff: Option<&str>,
    ) -> (StatusCode, Value) {
        match xff {
            Some(forwarded) => {
                self.signed_with_headers(
                    creds,
                    http_method,
                    uri,
                    body,
                    peer_ip,
                    &[("X-Forwarded-For", forwarded)],
                )
                .await
            }
            None => {
                self.signed_with_headers(creds, http_method, uri, body, peer_ip, &[])
                    .await
            }
        }
    }

    async fn signed(
        &self,
        key: &str,
        secret: &str,
        http_method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.signed_with_peer(
            (key, secret),
            http_method,
            uri,
            body,
            Ipv4Addr::LOCALHOST,
            None,
        )
        .await
    }

    async fn public_get(&self, uri: &str, peer_ip: Ipv4Addr) -> StatusCode {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .extension(ConnectInfo(SocketAddr::new(IpAddr::V4(peer_ip), 50_000)))
            .body(Body::empty())
            .expect("feed req");
        self.send_raw(req).await.0
    }

    async fn send_raw(&self, req: Request<Body>) -> (StatusCode, Value) {
        let resp = create_app(self.state.clone())
            .oneshot(req)
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("bytes");
        if bytes.is_empty() {
            (status, Value::Null)
        } else {
            let val = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
            (status, val)
        }
    }
}

#[tokio::test]
async fn canonical_v1_verifies_original_uri_timestamp_bounds_and_single_use_anti_replay() {
    let harness = RbacHarness::new(15, "").await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    let req_no_key = Request::builder()
        .method(Method::GET)
        .uri("/api/auth/me")
        .extension(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            44_000,
        )))
        .body(Body::empty())
        .expect("no key req");
    let (st_no_key, _) = harness.send_raw(req_no_key).await;
    assert_eq!(st_no_key, StatusCode::UNAUTHORIZED);

    // OriginalUri verification: signing `/auth/me` instead of `/api/auth/me` is rejected!
    let ts_stripped = now.to_string();
    let stripped_payload = canonical_v1_payload("GET", "/auth/me", &ts_stripped, &[]);
    let stripped_sig = compute_signature(MASTER_SECRET, &stripped_payload).expect("sig");
    let req_stripped = Request::builder()
        .method(Method::GET)
        .uri("/api/auth/me")
        .header("X-API-Key", MASTER_KEY)
        .header("X-Timestamp", &ts_stripped)
        .header("X-Signature-256", stripped_sig)
        .extension(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            44_000,
        )))
        .body(Body::empty())
        .expect("stripped req");
    let (st_stripped, _) = harness.send_raw(req_stripped).await;
    assert_eq!(st_stripped, StatusCode::UNAUTHORIZED);

    // Valid signature over `/api/auth/me` succeeds on first use, and is rejected on replay!
    let ts_valid = (now - 1).to_string();
    let valid_payload = canonical_v1_payload("GET", "/api/auth/me", &ts_valid, &[]);
    let valid_sig = compute_signature(MASTER_SECRET, &valid_payload).expect("sig");
    let make_valid_req = || {
        Request::builder()
            .method(Method::GET)
            .uri("/api/auth/me")
            .header("X-API-Key", MASTER_KEY)
            .header("X-Timestamp", &ts_valid)
            .header("X-Signature-256", &valid_sig)
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                44_000,
            )))
            .body(Body::empty())
            .expect("valid req")
    };
    let (st_first, body_first) = harness.send_raw(make_valid_req()).await;
    assert_eq!(st_first, StatusCode::OK);
    assert_eq!(body_first["is_master"], true);

    let (st_replay, body_replay) = harness.send_raw(make_valid_req()).await;
    assert_eq!(st_replay, StatusCode::UNAUTHORIZED);
    assert!(
        body_replay["error"]
            .as_str()
            .expect("err")
            .contains("already been used")
    );

    // Keep the future timestamp outside the window even if the clock ticks during the requests.
    for expired_ts in [now - 301, now + 360] {
        let ts_str = expired_ts.to_string();
        let payload = canonical_v1_payload("GET", "/api/auth/me", &ts_str, &[]);
        let sig = compute_signature(MASTER_SECRET, &payload).expect("sig");
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/auth/me")
            .header("X-API-Key", MASTER_KEY)
            .header("X-Timestamp", ts_str)
            .header("X-Signature-256", sig)
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                44_000,
            )))
            .body(Body::empty())
            .expect("expired req");
        let (st_exp, _) = harness.send_raw(req).await;
        assert_eq!(st_exp, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn enforces_single_master_invariant_and_master_pin_immutability() {
    let empty_db = db::connect("sqlite::memory:").await.expect("connect");
    db::run_migrations(&empty_db).await.expect("migrate");
    let unpinned = MasterPin::new();
    assert!(matches!(
        unpinned.pin_at_boot(&empty_db).await,
        Err(MasterPinError::NoMaster)
    ));

    let harness = RbacHarness::new(15, "").await;
    assert_eq!(harness.state.master_pin.get(), Some(harness.master_id));

    let now = timestamps::now_utc();
    let duplicate_master = api_key::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("Rogue Master".to_owned()),
        prefix: Set("roguemst".to_owned()),
        key_hash: Set(sha256_hex(b"rogue-master-key")),
        signing_secret_encrypted: Set("v1.plain.aa".to_owned()),
        bound_ips: Set(None),
        is_master: Set(true),
        is_active: Set(true),
        parent_key_id: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&harness.state.db)
    .await;
    assert!(duplicate_master.is_err());

    let mut forged = api_key::Model {
        id: Uuid::new_v4(),
        name: "Forged".to_owned(),
        prefix: "forged00".to_owned(),
        key_hash: "forged".to_owned(),
        signing_secret_encrypted: "v1.plain.aa".to_owned(),
        bound_ips: None,
        is_master: true,
        is_active: true,
        parent_key_id: None,
        created_at: now,
        updated_at: now,
    };
    harness
        .state
        .master_pin
        .authenticate(&harness.state.db, &mut forged)
        .await;
    assert!(!forged.is_master);

    let (st_field, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({ "name": "Attempt", "is_master": true })),
        )
        .await;
    assert_eq!(st_field, StatusCode::BAD_REQUEST);

    let mid = harness.master_id;
    for (http_method, uri, payload) in [
        (Method::DELETE, format!("/api/keys/{mid}"), None),
        (
            Method::PUT,
            format!("/api/keys/{mid}"),
            Some(json!({ "is_active": false })),
        ),
        (Method::POST, format!("/api/keys/{mid}/rotate"), None),
        (Method::GET, format!("/api/keys/{mid}/secret"), None),
    ] {
        let (st, _) = harness
            .signed(MASTER_KEY, MASTER_SECRET, http_method, &uri, payload)
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 on {uri}");
    }
}

#[tokio::test]
async fn lazy_master_pin_requires_the_index_and_live_promotion_is_demoted() {
    let harness = RbacHarness::new(15, "").await;
    let db = &harness.state.db;
    let fresh = MasterPin::new();
    db.execute(
        &Index::drop()
            .name("idx_api_keys_master_marker")
            .table(Alias::new("api_keys"))
            .to_owned(),
    )
    .await
    .expect("remove marker index");
    assert_eq!(fresh.resolve(db).await, None);
    assert_eq!(fresh.get(), None);

    let (created, daughter) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({"name": "Daughter"})),
        )
        .await;
    assert_eq!(created, StatusCode::CREATED);
    let daughter_id = Uuid::parse_str(daughter["id"].as_str().expect("key id")).expect("UUID");
    let mut active: api_key::ActiveModel = ApiKey::find_by_id(daughter_id)
        .one(db)
        .await
        .expect("load Daughter")
        .expect("Daughter exists")
        .into();
    active.is_master = Set(true);
    active
        .update(db)
        .await
        .expect("simulate external role change");

    let creds = (
        daughter["api_key"].as_str().expect("key"),
        daughter["signing_secret"].as_str().expect("secret"),
    );
    let (identity_status, identity) = harness
        .signed(creds.0, creds.1, Method::GET, "/api/auth/me", None)
        .await;
    assert_eq!(identity_status, StatusCode::OK);
    assert_eq!(identity["is_master"], false);
    let (admin_status, _) = harness
        .signed(creds.0, creds.1, Method::GET, "/api/keys", None)
        .await;
    assert_eq!(admin_status, StatusCode::FORBIDDEN);
    assert_eq!(harness.state.master_pin.get(), Some(harness.master_id));
}

#[tokio::test]
async fn key_creation_and_rotation_roll_back_if_audit_or_response_queries_fail() {
    let harness = RbacHarness::new(15, "").await;
    let db = &harness.state.db;
    let (created, daughter) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({"name": "Daughter"})),
        )
        .await;
    assert_eq!(created, StatusCode::CREATED);
    let daughter_id = Uuid::parse_str(daughter["id"].as_str().expect("key id")).expect("UUID");
    let original = ApiKey::find_by_id(daughter_id)
        .one(db)
        .await
        .expect("key query");
    let original_audit_count = AuditLog::find().count(db).await.expect("audit count");

    // Break the response view after the audit insert, then separately break the audit insert.
    db.execute(
        &Table::drop()
            .table(Alias::new("api_key_permissions"))
            .take(),
    )
    .await
    .expect("remove response data");
    let (rotation, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/keys/{daughter_id}/rotate"),
            None,
        )
        .await;
    assert_eq!(rotation, StatusCode::INTERNAL_SERVER_ERROR);
    let (creation, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({"name": "Rolled back"})),
        )
        .await;
    assert_eq!(creation, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ApiKey::find().count(db).await.expect("key count"), 2);
    assert_eq!(
        AuditLog::find().count(db).await.expect("audit count"),
        original_audit_count
    );

    db.execute(&Table::drop().table(Alias::new("audit_logs")).take())
        .await
        .expect("remove audit table");
    let (secret_rotation, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/keys/{daughter_id}/rotate-secret"),
            None,
        )
        .await;
    assert_eq!(secret_rotation, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        ApiKey::find_by_id(daughter_id)
            .one(db)
            .await
            .expect("key query"),
        original
    );
}

async fn seed_two_groups(harness: &RbacHarness) -> (String, String) {
    let (_, grp_a) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "group-alpha" })),
        )
        .await;
    let gid_a = grp_a["id"].as_str().expect("gid a").to_owned();

    let (_, grp_b) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "group-beta" })),
        )
        .await;
    let gid_b = grp_b["id"].as_str().expect("gid b").to_owned();

    let _ = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid_a}/sources"),
            Some(json!({
                "name": "alpha-src",
                "source_kind": "MANUAL",
                "manual_content": "alpha.example.com\n"
            })),
        )
        .await;
    (gid_a, gid_b)
}

#[tokio::test]
async fn daughter_permissions_and_live_revocation_immediately_gate_sources_and_feeds() {
    let harness = RbacHarness::new(25, "").await;
    let (gid_a, gid_b) = seed_two_groups(&harness).await;

    let (dk_st, dk) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "Daughter Alpha Exporter",
                "permissions": [{
                    "list_group_id": gid_a,
                    "can_manage_sources": false,
                    "can_export": true
                }]
            })),
        )
        .await;
    assert_eq!(dk_st, StatusCode::CREATED);
    let dk_id = dk["id"].as_str().expect("dk id").to_owned();
    let dk_key = dk["api_key"].as_str().expect("dk key").to_owned();
    let dk_sec = dk["signing_secret"].as_str().expect("dk sec").to_owned();
    let perm_id = dk["permissions"][0]["id"]
        .as_str()
        .expect("perm id")
        .to_owned();

    for (uri, payload) in [
        (
            format!("/api/groups/{gid_a}/sources"),
            json!({ "name": "unauth-src", "source_kind": "MANUAL", "manual_content": "unauth.example.com\n" }),
        ),
        (
            "/api/sources/test-fetch".to_owned(),
            json!({ "manual_content": "test.example.com\n" }),
        ),
        (
            "/api/endpoints".to_owned(),
            json!({ "name": "beta-ep", "group_ids": [gid_b] }),
        ),
    ] {
        let (st, _) = harness
            .signed(&dk_key, &dk_sec, Method::POST, &uri, Some(payload))
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    let (st_ep_alpha, ep_alpha) = harness
        .signed(
            &dk_key,
            &dk_sec,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "alpha-ep",
                "include_header_comments": false,
                "group_ids": [gid_a]
            })),
        )
        .await;
    assert_eq!(st_ep_alpha, StatusCode::CREATED);
    let token = ep_alpha["token_secret"].as_str().expect("tok").to_owned();

    let (st_grant, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/keys/{dk_id}/permissions"),
            Some(json!({ "list_group_id": gid_a, "can_manage_sources": true, "can_export": true })),
        )
        .await;
    assert_eq!(st_grant, StatusCode::OK);

    let (st_src_ok, _) = harness
        .signed(
            &dk_key,
            &dk_sec,
            Method::POST,
            &format!("/api/groups/{gid_a}/sources"),
            Some(json!({ "name": "daughter-added", "source_kind": "MANUAL", "manual_content": "added.example.org\n" })),
        )
        .await;
    assert_eq!(st_src_ok, StatusCode::CREATED);

    let (st_rev, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::DELETE,
            &format!("/api/keys/{dk_id}/permissions/{perm_id}"),
            None,
        )
        .await;
    assert_eq!(st_rev, StatusCode::NO_CONTENT);
    assert_eq!(
        harness
            .public_get(
                &format!("/feed/v1/{token}/list.txt"),
                Ipv4Addr::new(192, 0, 2, 10)
            )
            .await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn scoped_rate_limiter_allows_eight_format_burst_and_throttles_floods_and_probes() {
    let harness = RbacHarness::new(3, "").await;
    let (gid_a, _) = seed_two_groups(&harness).await;

    let (_, ep) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "burst-ep",
                "include_header_comments": false,
                "group_ids": [gid_a]
            })),
        )
        .await;
    let token = ep["token_secret"].as_str().expect("token").to_owned();

    let client_ip = Ipv4Addr::new(198, 51, 100, 88);
    for (tag, ext) in [
        ("onlydomains", "txt"),
        ("wildcard", "txt"),
        ("adblock", "txt"),
        ("dnsmasq", "txt"),
        ("rpz", "txt"),
        ("hosts", "txt"),
        ("unbound", "txt"),
        ("controld", "json"),
    ] {
        let st = harness
            .public_get(&format!("/feed/v1/{token}/{tag}/list.{ext}"), client_ip)
            .await;
        assert_eq!(st, StatusCode::OK, "burst failed on {tag}");
    }

    // Same (ip, ep, onlydomains) bucket has 2 remaining hits before 429
    for _ in 0..2 {
        assert_eq!(
            harness
                .public_get(&format!("/feed/v1/{token}/onlydomains/list.txt"), client_ip)
                .await,
            StatusCode::OK
        );
    }
    assert_eq!(
        harness
            .public_get(&format!("/feed/v1/{token}/onlydomains/list.txt"), client_ip)
            .await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Meanwhile controld bucket from the same IP is still within quota
    assert_eq!(
        harness
            .public_get(&format!("/feed/v1/{token}/controld/list.json"), client_ip)
            .await,
        StatusCode::OK
    );

    // Invalid-token scanner IP hits per-IP quota after 3 probes
    let probe_ip = Ipv4Addr::new(203, 0, 113, 99);
    for idx in 0..3 {
        assert_eq!(
            harness
                .public_get(&format!("/feed/v1/bad-tok-{idx}/list.txt"), probe_ip)
                .await,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        harness
            .public_get("/feed/v1/bad-tok-4/list.txt", probe_ip)
            .await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn enforces_bound_ips_with_trusted_proxies_and_audit_log_five_filter_parity() {
    let harness = RbacHarness::new(20, "127.0.0.1").await;

    let (_, dk) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "Subnet Scoped Key",
                "bound_ips": "198.51.100.0/24"
            })),
        )
        .await;
    let dk_id = dk["id"].as_str().expect("dk id").to_owned();
    let dk_key = dk["api_key"].as_str().expect("dk key").to_owned();
    let dk_sec = dk["signing_secret"].as_str().expect("dk sec").to_owned();

    let (st_allowed, _) = harness
        .signed_with_peer(
            (&dk_key, &dk_sec),
            Method::GET,
            "/api/auth/me",
            None,
            Ipv4Addr::LOCALHOST,
            Some("198.51.100.77"),
        )
        .await;
    assert_eq!(st_allowed, StatusCode::OK);

    let (st_denied, _) = harness
        .signed_with_peer(
            (&dk_key, &dk_sec),
            Method::GET,
            "/api/auth/me",
            None,
            Ipv4Addr::LOCALHOST,
            Some("203.0.113.77"),
        )
        .await;
    assert_eq!(st_denied, StatusCode::FORBIDDEN);

    let (st_spoofed, _) = harness
        .signed_with_peer(
            (&dk_key, &dk_sec),
            Method::GET,
            "/api/auth/me",
            None,
            Ipv4Addr::new(203, 0, 113, 77),
            Some("198.51.100.77"),
        )
        .await;
    assert_eq!(st_spoofed, StatusCode::FORBIDDEN);

    let (_, grp) = harness
        .signed_with_peer(
            (MASTER_KEY, MASTER_SECRET),
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "audit-filter-group" })),
            Ipv4Addr::LOCALHOST,
            Some("192.0.2.222"),
        )
        .await;
    let created_ts = grp["created_at"].as_str().expect("created_at");

    verify_combined_audit_filters(&harness, created_ts, &dk_id).await;
}

async fn verify_combined_audit_filters(harness: &RbacHarness, created_ts: &str, dk_id: &str) {
    let query_uri = format!(
        "/api/audit-logs?api_key=System%20Master&action_exact=GROUP_CREATE&target_resource=audit-filter-group&client_ip=192.0.2.222&from={created_ts}&until=2099-12-31T23:59:59Z"
    );
    let (audit_st, audit_rows) = harness
        .signed(MASTER_KEY, MASTER_SECRET, Method::GET, &query_uri, None)
        .await;
    assert_eq!(audit_st, StatusCode::OK);
    let arr = audit_rows.as_array().expect("audit array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["action"], "GROUP_CREATE");
    assert_eq!(arr[0]["client_ip"], "192.0.2.222");
    assert_eq!(arr[0]["created_at"], arr[0]["timestamp"]);

    let exact_audit_ts = arr[0]["created_at"].as_str().expect("audit created_at");
    let (_, exact_bound_rows) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            &format!(
                "/api/audit-logs?action=GROUP_CRE&from={exact_audit_ts}&until={exact_audit_ts}"
            ),
            None,
        )
        .await;
    assert_eq!(exact_bound_rows.as_array().expect("exact bound").len(), 1);

    let (partial_st, partial_rows) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            "/api/audit-logs?action_exact=GROUP_CRE",
            None,
        )
        .await;
    assert_eq!(partial_st, StatusCode::OK);
    assert_eq!(partial_rows, json!([]));

    let (by_id_st, by_id_rows) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            &format!(
                "/api/audit-logs?api_key={}&target_resource={dk_id}",
                harness.master_id
            ),
            None,
        )
        .await;
    assert_eq!(by_id_st, StatusCode::OK);
    assert_eq!(by_id_rows.as_array().expect("by id").len(), 1);
}

#[tokio::test]
async fn endpoints_and_groups_reject_crlf_and_feeds_reject_conflicting_queries() {
    let harness = RbacHarness::new(15, "").await;

    let (st_crlf_grp, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "evil\r\nmal.example.com" })),
        )
        .await;
    assert_eq!(st_crlf_grp, StatusCode::BAD_REQUEST);

    let (st_grp, grp) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "query-check-group" })),
        )
        .await;
    assert_eq!(st_grp, StatusCode::CREATED);
    let grp_id = grp["id"].as_str().expect("grp id");

    let (st_crlf_ep, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "evil\r\nmal.example.org",
                "group_ids": [grp_id]
            })),
        )
        .await;
    assert_eq!(st_crlf_ep, StatusCode::BAD_REQUEST);

    let (st_ep, ep) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({ "name": "query-check-ep", "group_ids": [grp_id] })),
        )
        .await;
    assert_eq!(st_ep, StatusCode::CREATED);
    let token = ep["token_secret"].as_str().expect("token");

    assert_eq!(
        harness
            .public_get(
                &format!("/feed/v1/{token}/rpz/list.txt?format=hosts"),
                Ipv4Addr::LOCALHOST
            )
            .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        harness
            .public_get(
                &format!("/feed/v1/{token}/rpz/list.txt?bogus=1"),
                Ipv4Addr::LOCALHOST
            )
            .await,
        StatusCode::BAD_REQUEST
    );
    for (route, expected) in [
        ("hosts/list.txt", StatusCode::OK),
        ("controld/list.json", StatusCode::OK),
        ("controld/list.txt", StatusCode::NOT_FOUND),
        ("hosts/list.json", StatusCode::NOT_FOUND),
        ("controld.txt", StatusCode::NOT_FOUND),
        ("hosts.json", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            harness
                .public_get(&format!("/feed/v1/{token}/{route}"), Ipv4Addr::LOCALHOST)
                .await,
            expected,
            "{route}"
        );
    }
}

#[tokio::test]
async fn feed_access_denials_precede_extension_mismatches() {
    let harness = RbacHarness::new(100, "").await;
    for (payload, expected) in [
        (
            json!({"name":"disabled", "is_active":false}),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"name":"restricted", "bound_ips":"192.0.2.1"}),
            StatusCode::FORBIDDEN,
        ),
        (json!({"name":"active"}), StatusCode::NOT_FOUND),
    ] {
        let (status, ep) = harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::POST,
                "/api/endpoints",
                Some(payload),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_mismatched_feed_status(&harness, &ep, expected).await;
    }
}

async fn assert_mismatched_feed_status(harness: &RbacHarness, ep: &Value, expected: StatusCode) {
    let token = ep["token_secret"].as_str().expect("feed token");
    for leaf in ["list.json", "hosts.json", "hosts/list.json"] {
        assert_eq!(
            harness
                .public_get(&format!("/feed/v1/{token}/{leaf}"), Ipv4Addr::LOCALHOST)
                .await,
            expected,
            "{leaf}"
        );
    }
}

#[tokio::test]
async fn untagged_feed_extension_matches_the_default_or_query_format() {
    let harness = RbacHarness::new(15, "").await;
    for (default_format, extension, other_extension, other_format) in [
        ("onlydomains", "txt", "json", "controld"),
        ("controld", "json", "txt", "onlydomains"),
    ] {
        let (status, endpoint) = harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::POST,
                "/api/endpoints",
                Some(json!({"name": default_format, "default_format": default_format})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let token = endpoint["token_secret"].as_str().expect("feed token");
        assert_eq!(
            endpoint["feed_path"],
            format!("/feed/v1/{token}/list.{extension}")
        );

        for (route, expected) in [
            (format!("list.{extension}"), StatusCode::OK),
            (format!("list.{other_extension}"), StatusCode::NOT_FOUND),
            (
                format!("list.{other_extension}?format={other_format}"),
                StatusCode::OK,
            ),
            (
                format!("list.{other_extension}?format={default_format}"),
                StatusCode::NOT_FOUND,
            ),
            (
                format!("list.{extension}?format={other_format}"),
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_eq!(
                harness
                    .public_get(&format!("/feed/v1/{token}/{route}"), Ipv4Addr::LOCALHOST)
                    .await,
                expected,
                "{default_format}: {route}"
            );
        }
    }
}

#[tokio::test]
async fn preview_enforces_live_export_revocation() {
    let harness = RbacHarness::new(15, "").await;

    let (_, grp) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "preview-rbac-group" })),
        )
        .await;
    let grp_id = grp["id"].as_str().expect("grp id");

    let (st_src, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{grp_id}/sources"),
            Some(json!({
                "name": "manual-preview",
                "source_kind": "MANUAL",
                "manual_content": "preview-blocked.example.com\n"
            })),
        )
        .await;
    assert_eq!(st_src, StatusCode::CREATED);

    let (_, dk) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "Preview Daughter",
                "permissions": [{
                    "list_group_id": grp_id,
                    "can_manage_sources": false,
                    "can_export": true
                }]
            })),
        )
        .await;
    let dk_id = dk["id"].as_str().expect("dk id");
    let dk_key = dk["api_key"].as_str().expect("dk key");
    let dk_sec = dk["signing_secret"].as_str().expect("dk sec");
    let perm_id = dk["permissions"][0]["id"].as_str().expect("perm id");

    let (st_ep, ep) = harness
        .signed(
            dk_key,
            dk_sec,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "preview-ep",
                "group_ids": [grp_id]
            })),
        )
        .await;
    assert_eq!(st_ep, StatusCode::CREATED);
    let ep_id = ep["id"].as_str().expect("ep id");

    for method in [Method::GET, Method::POST] {
        let (st_ok, body_ok) = harness
            .signed(
                dk_key,
                dk_sec,
                method.clone(),
                &format!("/api/endpoints/{ep_id}/preview"),
                None,
            )
            .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert!(
            body_ok["preview_text"]
                .as_str()
                .expect("preview")
                .contains("preview-blocked.example.com")
        );
    }

    let (st_rev, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::DELETE,
            &format!("/api/keys/{dk_id}/permissions/{perm_id}"),
            None,
        )
        .await;
    assert_eq!(st_rev, StatusCode::NO_CONTENT);

    assert_mismatched_feed_status(&harness, &ep, StatusCode::FORBIDDEN).await;

    for method in [Method::GET, Method::POST] {
        let (st_denied, _) = harness
            .signed(
                dk_key,
                dk_sec,
                method,
                &format!("/api/endpoints/{ep_id}/preview"),
                None,
            )
            .await;
        assert_eq!(st_denied, StatusCode::FORBIDDEN);
    }
}

fn nonexistent_id_probe_cases(
    fake_id: Uuid,
    fake_id_2: Uuid,
    gid_a: &str,
) -> Vec<(Method, String, Option<Value>)> {
    let mut cases = nonexistent_resource_probes(fake_id, fake_id_2);
    cases.extend(nonexistent_key_probes(fake_id, fake_id_2, gid_a));
    cases
}

fn nonexistent_resource_probes(
    fake_id: Uuid,
    fake_id_2: Uuid,
) -> Vec<(Method, String, Option<Value>)> {
    vec![
        (Method::GET, format!("/api/groups/{fake_id}"), None),
        (
            Method::PUT,
            format!("/api/groups/{fake_id}"),
            Some(json!({ "name": "x" })),
        ),
        (Method::DELETE, format!("/api/groups/{fake_id}"), None),
        (Method::POST, format!("/api/groups/{fake_id}/refresh"), None),
        (Method::GET, format!("/api/groups/{fake_id}/sources"), None),
        (
            Method::POST,
            format!("/api/groups/{fake_id}/sources"),
            Some(
                json!({ "name": "s", "source_kind": "MANUAL", "manual_content": "a.example.com" }),
            ),
        ),
        (Method::GET, format!("/api/sources/{fake_id}"), None),
        (
            Method::PUT,
            format!("/api/sources/{fake_id}"),
            Some(json!({ "name": "s2" })),
        ),
        (Method::DELETE, format!("/api/sources/{fake_id}"), None),
        (
            Method::POST,
            format!("/api/sources/{fake_id}/refresh"),
            None,
        ),
        (
            Method::PUT,
            format!("/api/exclusions/{fake_id}"),
            Some(json!({ "name": "e2" })),
        ),
        (Method::DELETE, format!("/api/exclusions/{fake_id}"), None),
        (
            Method::POST,
            format!("/api/exclusions/{fake_id}/refresh"),
            None,
        ),
        (
            Method::POST,
            format!("/api/exclusions/{fake_id}/entries"),
            Some(json!({ "domain": "allow.example.com" })),
        ),
        (
            Method::DELETE,
            format!("/api/exclusions/{fake_id}/entries/{fake_id_2}"),
            None,
        ),
        (Method::GET, format!("/api/endpoints/{fake_id}"), None),
        (
            Method::PUT,
            format!("/api/endpoints/{fake_id}"),
            Some(json!({ "name": "ep2" })),
        ),
        (Method::DELETE, format!("/api/endpoints/{fake_id}"), None),
        (
            Method::POST,
            format!("/api/endpoints/{fake_id}/rotate"),
            None,
        ),
        (
            Method::PUT,
            format!("/api/endpoints/{fake_id}/owner"),
            Some(json!({ "owner_key_id": fake_id_2 })),
        ),
        (
            Method::GET,
            format!("/api/endpoints/{fake_id}/preview"),
            None,
        ),
        (
            Method::POST,
            format!("/api/endpoints/{fake_id}/preview"),
            None,
        ),
    ]
}

fn nonexistent_key_probes(
    fake_id: Uuid,
    fake_id_2: Uuid,
    gid_a: &str,
) -> Vec<(Method, String, Option<Value>)> {
    vec![
        (
            Method::PUT,
            format!("/api/keys/{fake_id}"),
            Some(json!({ "name": "k2" })),
        ),
        (
            Method::PATCH,
            format!("/api/keys/{fake_id}"),
            Some(json!({ "name": "k2" })),
        ),
        (Method::DELETE, format!("/api/keys/{fake_id}"), None),
        (Method::POST, format!("/api/keys/{fake_id}/rotate"), None),
        (
            Method::POST,
            format!("/api/keys/{fake_id}/rotate-secret"),
            None,
        ),
        (Method::GET, format!("/api/keys/{fake_id}/secret"), None),
        (
            Method::GET,
            format!("/api/keys/{fake_id}/permissions"),
            None,
        ),
        (
            Method::POST,
            format!("/api/keys/{fake_id}/permissions"),
            Some(json!({ "list_group_id": gid_a })),
        ),
        (
            Method::DELETE,
            format!("/api/keys/{fake_id}/permissions/{fake_id_2}"),
            None,
        ),
        (Method::GET, "/api/keys".to_owned(), None),
        (Method::GET, "/api/settings".to_owned(), None),
        (Method::GET, "/api/audit-logs".to_owned(), None),
    ]
}

#[tokio::test]
async fn non_privileged_keys_receive_403_not_404_when_probing_nonexistent_ids() {
    let harness = RbacHarness::new(15, "").await;
    let (_, grp_a) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "probe-group-a" })),
        )
        .await;
    let gid_a = grp_a["id"].as_str().expect("gid a");

    let (_, zero_dk) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({ "name": "Zero Priv Daughter" })),
        )
        .await;
    let zero_key = zero_dk["api_key"].as_str().expect("zero key");
    let zero_sec = zero_dk["signing_secret"].as_str().expect("zero sec");

    let (_, limited_dk) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "Limited Daughter",
                "permissions": [{
                    "list_group_id": gid_a,
                    "can_manage_sources": false,
                    "can_export": true
                }]
            })),
        )
        .await;
    let lim_key = limited_dk["api_key"].as_str().expect("lim key");
    let lim_sec = limited_dk["signing_secret"].as_str().expect("lim sec");

    let fake_id = Uuid::new_v4();
    let fake_id_2 = Uuid::new_v4();
    for uri in [
        format!("/api/exclusions/{fake_id}"),
        format!("/api/exclusions/{fake_id}/entries"),
    ] {
        let (st, _) = harness
            .signed(zero_key, zero_sec, Method::GET, &uri, None)
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "zero-priv probe {uri}");
    }

    let common_probes = nonexistent_id_probe_cases(fake_id, fake_id_2, gid_a);
    for (key, sec, label) in [
        (zero_key, zero_sec, "zero-priv"),
        (lim_key, lim_sec, "limited"),
    ] {
        for (mth, uri, body) in &common_probes {
            let (st, _) = harness
                .signed(key, sec, mth.clone(), uri, body.clone())
                .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "{label} key probing {mth} {uri} must get 403, not {st}"
            );
        }
    }

    for uri in [
        format!("/api/groups/{fake_id}"),
        format!("/api/sources/{fake_id}"),
        format!("/api/exclusions/{fake_id}"),
        format!("/api/endpoints/{fake_id}"),
        format!("/api/endpoints/{fake_id}/preview"),
    ] {
        let (st, _) = harness
            .signed(MASTER_KEY, MASTER_SECRET, Method::GET, &uri, None)
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "master missing {uri}");
    }
}

#[tokio::test]
async fn canonical_v1_percent_encoding_method_tampering_and_deleted_key_rejected() {
    let harness = RbacHarness::new(15, "127.0.0.1").await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    let encoded_uri = "/api/audit-logs?action=GROUP%20REFRESH";
    let ts1 = now.to_string();
    let bad_payload =
        canonical_v1_payload("GET", "/api/audit-logs?action=GROUP REFRESH", &ts1, &[]);
    let bad_sig = compute_signature(MASTER_SECRET, &bad_payload).expect("sig");
    let req_decoded_sig = Request::builder()
        .method(Method::GET)
        .uri(encoded_uri)
        .header("X-API-Key", MASTER_KEY)
        .header("X-Timestamp", &ts1)
        .header("X-Signature-256", bad_sig)
        .extension(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            44_000,
        )))
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        harness.send_raw(req_decoded_sig).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (st_enc_ok, _) = harness
        .signed(MASTER_KEY, MASTER_SECRET, Method::GET, encoded_uri, None)
        .await;
    assert_eq!(st_enc_ok, StatusCode::OK);

    let ts2 = (now - 1).to_string();
    let method_payload = canonical_v1_payload("GET", "/api/groups", &ts2, b"{}");
    let method_sig = compute_signature(MASTER_SECRET, &method_payload).expect("sig");
    let req_wrong_method = Request::builder()
        .method(Method::POST)
        .uri("/api/groups")
        .header("X-API-Key", MASTER_KEY)
        .header("X-Timestamp", &ts2)
        .header("X-Signature-256", method_sig)
        .header("Content-Type", "application/json")
        .extension(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            44_000,
        )))
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        harness.send_raw(req_wrong_method).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (_, dk) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({ "name": "Ephemeral Key" })),
        )
        .await;
    let dk_id = dk["id"].as_str().expect("id");
    let dk_key = dk["api_key"].as_str().expect("key");
    let dk_sec = dk["signing_secret"].as_str().expect("sec");
    let (st_del, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::DELETE,
            &format!("/api/keys/{dk_id}"),
            None,
        )
        .await;
    assert_eq!(st_del, StatusCode::NO_CONTENT);
    let (st_deleted_auth, _) = harness
        .signed(dk_key, dk_sec, Method::GET, "/api/auth/me", None)
        .await;
    assert_eq!(st_deleted_auth, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn hostile_api_inputs_are_rejected_with_bad_request() {
    let harness = RbacHarness::new(15, "127.0.0.1").await;
    let (_, grp) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "hostile-input-group" })),
        )
        .await;
    let gid = grp["id"].as_str().expect("gid");

    for (uri, payload) in [
        ("/api/keys", json!({ "name": "evil\r\nkey" })),
        ("/api/exclusions", json!({ "name": "evil\r\nexcl" })),
        (
            "/api/exclusions",
            json!({ "name": "bad-url-excl", "source_url": "https://feeds.example.org/\r\nlist.txt" }),
        ),
        (
            &format!("/api/groups/{gid}/sources"),
            json!({ "name": "bad-ua", "source_kind": "REMOTE_URL", "source_url": "https://feeds.example.org/a.txt", "user_agent": "ua\r\nX: 1" }),
        ),
        (
            &format!("/api/groups/{gid}/sources"),
            json!({ "name": "bad-hdr", "source_kind": "REMOTE_URL", "source_url": "https://feeds.example.org/a.txt", "parser_config_json": "{\"headers\":{\"Host\":\"169.254.169.254\"}}" }),
        ),
        (
            &format!("/api/groups/{gid}/sources"),
            json!({ "name": "userinfo", "source_kind": "REMOTE_URL", "source_url": "https://user:pass@feeds.example.org/a.txt" }),
        ),
    ] {
        let (st, _) = harness
            .signed(MASTER_KEY, MASTER_SECRET, Method::POST, uri, Some(payload))
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 on {uri}");
    }
}

fn feed_request(uri: &str) -> Request<Body> {
    Request::get(uri)
        .extension(ConnectInfo(SocketAddr::new(
            Ipv4Addr::new(192, 0, 2, 1).into(),
            50_000,
        )))
        .body(Body::empty())
        .expect("feed request")
}

#[tokio::test]
async fn public_feed_sets_nosniff_and_etag_304_across_statuses() {
    let harness = RbacHarness::new(15, "127.0.0.1").await;
    let (_, grp) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "nosniff-group" })),
        )
        .await;
    let gid = grp["id"].as_str().expect("gid");
    let (_, src_ok) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid}/sources"),
            Some(json!({ "name": "manual-feed", "source_kind": "MANUAL", "manual_content": "nosniff.example.com\n" })),
        )
        .await;
    assert_eq!(src_ok["last_exact_count"], 1);
    let (_, ep) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({ "name": "nosniff-ep", "group_ids": [gid] })),
        )
        .await;
    let tok = ep["token_secret"].as_str().expect("tok");

    let app = create_app(harness.state.clone());
    let mut etag_val = String::new();
    for (uri, expected_status) in [
        (format!("/feed/v1/{tok}/list.txt"), StatusCode::OK),
        (
            format!("/feed/v1/{tok}/list.txt?unexpected=1"),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/feed/v1/unknown-token/list.txt".to_owned(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(feed_request(&uri))
            .await
            .expect("response");
        assert_eq!(resp.status(), expected_status, "uri={uri}");
        assert_eq!(
            resp.headers()
                .get("X-Content-Type-Options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()["cache-control"],
            if expected_status == StatusCode::OK {
                "private, no-cache"
            } else {
                "no-store"
            }
        );
        if expected_status == StatusCode::OK {
            etag_val = resp
                .headers()
                .get("ETag")
                .and_then(|v| v.to_str().ok())
                .expect("etag")
                .to_owned();
        }
    }

    let mut conditional = feed_request(&format!("/feed/v1/{tok}/list.txt"));
    conditional
        .headers_mut()
        .insert("If-None-Match", etag_val.parse().expect("etag header"));
    let resp_304 = app.oneshot(conditional).await.expect("response");
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(resp_304.headers()["cache-control"], "private, no-cache");
    assert_eq!(
        resp_304
            .headers()
            .get("X-Content-Type-Options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

#[tokio::test]
async fn consumed_signature_survives_a_failure_after_mutation_commit() {
    use simply_dns_list::entities::prelude::ExportEndpoint;

    let harness = RbacHarness::new(15, "").await;
    let db = &harness.state.db;
    let (status, endpoint) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name":"before-commit"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let endpoint_id: Uuid = serde_json::from_value(endpoint["id"].clone()).expect("endpoint id");
    let raw_token = endpoint["token_secret"].as_str().expect("token");
    let row = ExportEndpoint::find_by_id(endpoint_id)
        .one(db)
        .await
        .expect("query")
        .expect("row");
    assert_eq!(row.token_digest, sha256_hex(raw_token.as_bytes()));
    let sealed = row.token_sealed.as_deref().expect("sealed token");
    assert!(sealed.starts_with("v1.xchacha20poly1305."));
    assert_eq!(
        harness.state.cipher.open(sealed).expect("recover token"),
        raw_token
    );
    fail_next_endpoint_update_response(&harness, row).await;

    let target = format!("/api/endpoints/{endpoint_id}");
    let body = r#"{"name":"after-commit"}"#;
    let ts = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let signature = compute_signature(
        MASTER_SECRET,
        &canonical_v1_payload("PUT", &target, &ts, body.as_bytes()),
    )
    .expect("sign");
    let request = || {
        Request::put(&target)
            .header("X-API-Key", MASTER_KEY)
            .header("X-Timestamp", &ts)
            .header("X-Signature-256", &signature)
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::new(
                Ipv4Addr::LOCALHOST.into(),
                44_000,
            )))
            .body(Body::from(body))
            .expect("request")
    };
    assert_eq!(
        harness.send_raw(request()).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        harness.send_raw(request()).await.0,
        StatusCode::UNAUTHORIZED
    );
    let committed = ExportEndpoint::find_by_id(endpoint_id)
        .one(db)
        .await
        .expect("query")
        .expect("committed update");
    assert_eq!(committed.name, "after-commit");
    assert_eq!(
        AuditLog::find()
            .count(db)
            .await
            .expect("one audit per mutation"),
        2
    );

    db.execute(&Table::drop().table(Alias::new("audit_logs")).take())
        .await
        .expect("remove audit table");
    let (status, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("{target}/rotate"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        ExportEndpoint::find_by_id(endpoint_id)
            .one(db)
            .await
            .expect("query"),
        Some(committed)
    );
}

async fn fail_next_endpoint_update_response(
    harness: &RbacHarness,
    row: simply_dns_list::entities::export_endpoint::Model,
) {
    use simply_dns_list::entities::export_endpoint;

    // Break the post-commit owner lookup while keeping Master authentication intact.
    let db = &harness.state.db;
    let mut owner: api_key::ActiveModel = ApiKey::find_by_id(harness.master_id)
        .one(db)
        .await
        .expect("query Master")
        .expect("Master exists")
        .into();
    let owner_id = Uuid::new_v4();
    owner.id = Set(owner_id);
    owner.key_hash = Set(sha256_hex(owner_id.as_bytes()));
    owner.is_master = Set(false);
    owner.insert(db).await.expect("insert endpoint owner");
    let mut edit: export_endpoint::ActiveModel = row.into();
    edit.owner_key_id = Set(owner_id);
    edit.update(db)
        .await
        .expect("assign distinct endpoint owner");
    db.execute_unprepared(
        "CREATE TRIGGER test_fail_endpoint_response AFTER INSERT ON audit_logs
         WHEN NEW.action = 'ENDPOINT_UPDATE'
         BEGIN
             UPDATE api_keys SET created_at = 'corrupt-timestamp' WHERE is_master = 0;
         END",
    )
    .await
    .expect("install post-commit fault fixture");
}

#[tokio::test]
async fn daughter_source_and_endpoint_denials_match_for_missing_and_out_of_scope_ids() {
    let harness = RbacHarness::new(15, "").await;
    let (allowed, denied) = seed_two_groups(&harness).await;
    let (_, daughter) = harness.signed(
        MASTER_KEY, MASTER_SECRET, Method::POST, "/api/keys", Some(json!({
            "name":"denial fixture",
            "permissions":[{"list_group_id":allowed,"can_manage_sources":true,"can_export":true}]
        })),
    ).await;
    let key = daughter["api_key"].as_str().expect("daughter key");
    let secret = daughter["signing_secret"]
        .as_str()
        .expect("daughter secret");
    let (_, source) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{denied}/sources"),
            Some(json!({"name":"out-of-scope","manual_content":"denied.example.test"})),
        )
        .await;
    let (_, endpoint) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name":"unowned-endpoint"})),
        )
        .await;
    for (prefix, id, method, suffix, body) in [
        ("sources", &source["id"], Method::GET, "", None),
        (
            "sources",
            &source["id"],
            Method::PUT,
            "",
            Some(json!({"name":"denied-edit"})),
        ),
        ("sources", &source["id"], Method::DELETE, "", None),
        ("sources", &source["id"], Method::POST, "/refresh", None),
        ("endpoints", &endpoint["id"], Method::GET, "", None),
        (
            "endpoints",
            &endpoint["id"],
            Method::PUT,
            "",
            Some(json!({"name":"denied-edit"})),
        ),
        ("endpoints", &endpoint["id"], Method::DELETE, "", None),
        ("endpoints", &endpoint["id"], Method::POST, "/rotate", None),
    ] {
        let real = format!("/api/{prefix}/{}{suffix}", id.as_str().expect("id"));
        let missing = format!("/api/{prefix}/{}{suffix}", Uuid::new_v4());
        let denied = harness
            .signed(key, secret, method.clone(), &real, body.clone())
            .await;
        let unknown = harness
            .signed(key, secret, method.clone(), &missing, body.clone())
            .await;
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
        assert_eq!(denied, unknown);
        let master_miss = harness
            .signed(MASTER_KEY, MASTER_SECRET, method, &missing, body)
            .await;
        assert_eq!(master_miss.0, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn source_credentials_are_write_only_and_omitted_edits_preserve_them() {
    use simply_dns_list::entities::prelude::ListSource;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    let harness = RbacHarness::new(15, "").await;
    let upstream = MockServer::start().await;
    let destination = format!(
        "{}/list.txt?pass=synthetic-url-value#synthetic-fragment",
        upstream.uri()
    );
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/list.txt"))
        .and(matchers::query_param("pass", "synthetic-url-value"))
        .and(matchers::header("X-Feed-Key", "synthetic-header-value"))
        .and(matchers::header("User-Agent", "synthetic-agent-value"))
        .respond_with(ResponseTemplate::new(200).set_body_string("restricted.example.test\n"))
        .expect(1)
        .mount(&upstream)
        .await;
    let (group, _) = seed_two_groups(&harness).await;
    let collection = format!("/api/groups/{group}/sources");
    let (status, source) = harness.signed(
        MASTER_KEY, MASTER_SECRET, Method::POST, &collection, Some(json!({
            "name":"write-only", "source_url":destination,
            "parser_config_json":r#"{"allow_empty":false,"headers":{"X-Feed-Key":"synthetic-header-value"}}"#,
            "user_agent":"synthetic-agent-value"
        })),
    ).await;
    assert_eq!(status, StatusCode::CREATED, "{source}");
    let id: Uuid = serde_json::from_value(source["id"].clone()).expect("source ID");
    let path = format!("/api/sources/{id}");
    assert_eq!(source["has_source_url"], true);
    assert_eq!(source["has_outbound_headers"], true);
    assert_eq!(source["has_user_agent"], true);
    assert_eq!(source["parser_config_json"], r#"{"allow_empty":false}"#);
    let before = ListSource::find_by_id(id)
        .one(&harness.state.db)
        .await
        .expect("query")
        .expect("source");
    for field in [
        &before.source_url,
        &before.outbound_headers_sealed,
        &before.user_agent,
    ] {
        assert!(
            field
                .as_deref()
                .expect("envelope")
                .starts_with("v1.xchacha20poly1305.")
        );
    }
    let (status, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &path,
            Some(json!({"name":"write-only-edited","parser_config_json":"{}"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let after = ListSource::find_by_id(id)
        .one(&harness.state.db)
        .await
        .expect("query")
        .expect("source");
    assert_eq!(after.source_url, before.source_url);
    assert_eq!(
        after.outbound_headers_sealed,
        before.outbound_headers_sealed
    );
    assert_eq!(after.user_agent, before.user_agent);
    verify_daughter_source_redaction(&harness, &group, [&path, &collection]).await;
    let (status, rejected) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &path,
            Some(json!({"source_url":"http://localhost:1/list.txt?pass=synthetic-other"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!rejected.to_string().contains("synthetic-other"));
    let (status, result) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("{path}/refresh"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["status"], "SUCCESS");
}

async fn verify_daughter_source_redaction(harness: &RbacHarness, group: &str, paths: [&str; 2]) {
    let (_, daughter) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name":"read-only fixture","permissions":[{"list_group_id":group,"can_export":true}]
            })),
        )
        .await;
    for read in paths {
        let (status, response) = harness
            .signed(
                daughter["api_key"].as_str().expect("key"),
                daughter["signing_secret"].as_str().expect("secret"),
                Method::GET,
                read,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let raw = response.to_string();
        for secret in [
            "synthetic-url-value",
            "synthetic-fragment",
            "synthetic-header-value",
            "synthetic-agent-value",
        ] {
            assert!(!raw.contains(secret));
        }
    }
}

#[tokio::test]
async fn feed_admission_bounds_concurrent_database_lookups_and_sequential_probes() {
    use sea_orm::TransactionTrait as _;

    let harness = Arc::new(RbacHarness::new(2, "").await);
    let hold = harness
        .state
        .db
        .begin()
        .await
        .expect("hold the only database connection");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    for _ in 0..12 {
        let harness = harness.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let status = harness
                .public_get("/feed/v1/invalid/list.txt", Ipv4Addr::LOCALHOST)
                .await;
            tx.send(status).expect("result receiver");
        });
    }
    drop(tx);
    for _ in 0..10 {
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await;
        assert_eq!(
            response.expect("denial before database is available"),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
    }
    assert!(rx.try_recv().is_err());
    hold.commit().await.expect("release database");
    for _ in 0..2 {
        assert_eq!(rx.recv().await, Some(StatusCode::NOT_FOUND));
    }
    assert_eq!(rx.recv().await, None);
    assert_eq!(
        harness
            .public_get("/feed/v1/invalid/list.txt", Ipv4Addr::LOCALHOST)
            .await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn browser_and_signed_api_apply_cache_and_security_headers() {
    let harness = RbacHarness::new(1, "").await;
    let app = create_app(harness.state);
    for (uri, expected, cache) in [
        ("/", StatusCode::OK, None),
        ("/api/auth/me", StatusCode::UNAUTHORIZED, Some("no-store")),
        (
            "/feed/v1/unknown/list.txt",
            StatusCode::NOT_FOUND,
            Some("no-store"),
        ),
        (
            "/feed/v1/unknown/list.txt",
            StatusCode::TOO_MANY_REQUESTS,
            Some("no-store"),
        ),
        (
            "/feed/v1/unknown/missing/extra/path",
            StatusCode::NOT_FOUND,
            Some("no-store"),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .extension(ConnectInfo(SocketAddr::new(
                        Ipv4Addr::LOCALHOST.into(),
                        44_000,
                    )))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), expected);
        let headers = response.headers();
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            cache
        );
        assert_eq!(headers["referrer-policy"], "no-referrer");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["x-frame-options"], "DENY");
        let csp = headers["content-security-policy"].to_str().expect("CSP");
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("img-src 'self'"));
        assert!(csp.contains("font-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("unsafe-inline"));
        assert!(!headers.contains_key("access-control-allow-origin"));
    }
}

#[tokio::test]
async fn source_group_cadence_accepts_the_alias_and_rejects_unknown_keys() {
    let harness = RbacHarness::new(15, "").await;
    for (index, field) in ["refresh_interval_seconds", "refresh_interval_secs"]
        .into_iter()
        .enumerate()
    {
        let (status, group) = harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::POST,
                "/api/groups",
                Some(json!({"name": format!("cadence-{index}"), field: 600})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(group["refresh_interval_seconds"], 600);
        assert!(group.get("refresh_interval_secs").is_none());
        let uri = format!("/api/groups/{}", group["id"].as_str().expect("group ID"));
        let (status, group) = harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::PUT,
                &uri,
                Some(json!({field: 900})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(group["refresh_interval_seconds"], 900);
        assert_eq!(
            harness
                .signed(
                    MASTER_KEY,
                    MASTER_SECRET,
                    Method::PUT,
                    &uri,
                    Some(json!({"refresh_interval_minutes": 10})),
                )
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn endpoint_exclusion_links_use_exclusion_detail_scope_before_looking_up_ids() {
    let harness = RbacHarness::new(15, "").await;
    let (group, _) = seed_two_groups(&harness).await;
    let (status, exclusion) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "link scope"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let existing = exclusion["id"].as_str().expect("exclusion ID");
    let (status, daughter) = harness.signed(
        MASTER_KEY, MASTER_SECRET, Method::POST, "/api/keys",
        Some(json!({
            "name": "Exclusion link Daughter",
            "permissions": [{"list_group_id": group, "can_export": false, "can_manage_sources": true}]
        })),
    ).await;
    assert_eq!(status, StatusCode::CREATED);
    let key = daughter["api_key"].as_str().expect("Daughter key");
    let secret = daughter["signing_secret"]
        .as_str()
        .expect("Daughter signing credential");

    let (linked, endpoint) = harness
        .signed(
            key,
            secret,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name": "linked endpoint", "exclusion_group_ids": [existing]})),
        )
        .await;
    assert_eq!(linked, StatusCode::CREATED);
    assert_eq!(endpoint["exclusion_group_ids"], json!([existing]));
    let endpoint_uri = format!(
        "/api/endpoints/{}",
        endpoint["id"].as_str().expect("endpoint ID")
    );
    let missing = Uuid::new_v4().to_string();
    let paths = [
        format!("/api/exclusions/{existing}"),
        format!("/api/exclusions/{missing}"),
    ];
    for (id, detail, expected) in [
        (existing, &paths[0], StatusCode::OK),
        (missing.as_str(), &paths[1], StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            harness
                .signed(key, secret, Method::GET, detail, None)
                .await
                .0,
            expected
        );
        assert_eq!(
            harness
                .signed(
                    key,
                    secret,
                    Method::PUT,
                    &endpoint_uri,
                    Some(json!({"exclusion_group_ids": [id]})),
                )
                .await
                .0,
            expected
        );
    }

    // Exercise replacement validation on an endpoint whose existing links remain readable.
    let (status, _) = harness
        .signed(
            key,
            secret,
            Method::PUT,
            &endpoint_uri,
            Some(json!({"exclusion_group_ids": []})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let key_id = daughter["id"].as_str().expect("Daughter ID");
    revoke_first_grant(&harness, key_id).await;

    assert_ungranted_exclusion_links(&harness, (key, secret), &endpoint_uri, [existing, &missing])
        .await;
    let (status, edited) = harness
        .signed(
            key,
            secret,
            Method::PUT,
            &endpoint_uri,
            Some(json!({"description": "routine update"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(edited["exclusion_group_ids"], json!([]));
}

async fn revoke_first_grant(harness: &RbacHarness, key_id: &str) {
    let permissions_uri = format!("/api/keys/{key_id}/permissions");
    let (status, permissions) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            &permissions_uri,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let permission_id = permissions[0]["id"].as_str().expect("grant ID");
    assert_eq!(
        harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::DELETE,
                &format!("{permissions_uri}/{permission_id}"),
                None,
            )
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}

async fn assert_ungranted_exclusion_links(
    harness: &RbacHarness,
    (key, secret): (&str, &str),
    endpoint_uri: &str,
    ids: [&str; 2],
) {
    let mut denied = None;
    for id in ids {
        for (method, path, payload) in [
            (Method::GET, format!("/api/exclusions/{id}"), None),
            (
                Method::POST,
                "/api/endpoints".to_owned(),
                Some(json!({"name": "forbidden link", "exclusion_group_ids": [id]})),
            ),
            (
                Method::PUT,
                endpoint_uri.to_owned(),
                Some(json!({"exclusion_group_ids": [id]})),
            ),
        ] {
            let (status, body) = harness.signed(key, secret, method, &path, payload).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(&body, denied.get_or_insert_with(|| body.clone()));
        }
    }
}

#[tokio::test]
async fn daughter_endpoint_reads_and_mutations_enforce_linked_resource_scope() {
    let harness = RbacHarness::new(15, "").await;
    let (visible, hidden, exclusion, daughter) = seed_endpoint_read_scope(&harness).await;
    let key = daughter["api_key"].as_str().expect("Daughter key");
    let secret = daughter["signing_secret"]
        .as_str()
        .expect("Daughter signing credential");
    let (status, source_endpoint) = harness
        .signed(
            key,
            secret,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name": "source endpoint", "group_ids": [visible]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, exclusion_endpoint) = harness
        .signed(
            key,
            secret,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name": "exclusion endpoint", "exclusion_group_ids": [exclusion["id"]]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let source_path = format!(
        "/api/endpoints/{}",
        source_endpoint["id"].as_str().expect("source endpoint ID")
    );
    let exclusion_path = format!(
        "/api/endpoints/{}",
        exclusion_endpoint["id"]
            .as_str()
            .expect("exclusion endpoint ID")
    );
    let (status, master_view) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &source_path,
            Some(json!({"group_ids": [visible, hidden]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(master_view["compiled_domains_count"], 2);
    let exclusion_id = exclusion["id"].as_str().expect("exclusion ID");
    assert_no_endpoint_token(&master_view);
    let exclusion_feed = exclusion_endpoint["feed_path"]
        .as_str()
        .expect("issued URL");
    assert_eq!(
        harness
            .public_get(exclusion_feed, Ipv4Addr::LOCALHOST)
            .await,
        StatusCode::OK
    );

    let (status, endpoints) = harness
        .signed(key, secret, Method::GET, "/api/endpoints", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(endpoints.as_array().expect("endpoints").len(), 1);
    assert_eq!(endpoints[0]["id"], exclusion_endpoint["id"]);
    assert_eq!(endpoints[0]["exclusion_group_ids"], json!([exclusion_id]));
    assert_no_endpoint_token(&endpoints[0]);
    for (method, payload) in [
        (Method::GET, None),
        (Method::PUT, Some(json!({"description": "allowed edit"}))),
        (Method::PATCH, Some(json!({"description": "another edit"}))),
    ] {
        let (status, response) = harness
            .signed(key, secret, method, &exclusion_path, payload)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_no_endpoint_token(&response);
    }
    let missing_path = format!("/api/endpoints/{}", Uuid::new_v4());
    assert_endpoint_denials(&harness, key, secret, &[&source_path, &missing_path]).await;

    revoke_first_grant(&harness, daughter["id"].as_str().expect("Daughter ID")).await;
    let (status, endpoints) = harness
        .signed(key, secret, Method::GET, "/api/endpoints", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(endpoints, json!([]));
    assert_eq!(
        harness
            .public_get(exclusion_feed, Ipv4Addr::LOCALHOST)
            .await,
        StatusCode::FORBIDDEN
    );
    assert_endpoint_denials(
        &harness,
        key,
        secret,
        &[&source_path, &exclusion_path, &missing_path],
    )
    .await;
}

fn assert_no_endpoint_token(response: &Value) {
    for field in ["token_secret", "feed_path", "format_paths"] {
        assert!(response.get(field).is_none(), "{field} must be omitted");
    }
}

async fn assert_endpoint_denials(harness: &RbacHarness, key: &str, secret: &str, paths: &[&str]) {
    let mut denied = None;
    for path in paths {
        for (method, suffix, payload) in [
            (Method::GET, "", None),
            (Method::GET, "/preview", None),
            (Method::PUT, "", Some(json!({"description": "denied edit"}))),
            (
                Method::PATCH,
                "",
                Some(json!({"group_ids": [], "exclusion_group_ids": []})),
            ),
            (Method::DELETE, "", None),
            (Method::POST, "/rotate", None),
        ] {
            let (status, body) = harness
                .signed(
                    key,
                    secret,
                    method.clone(),
                    &format!("{path}{suffix}"),
                    payload,
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}{suffix}");
            assert_eq!(&body, denied.get_or_insert_with(|| body.clone()));
        }
    }
}

async fn seed_endpoint_read_scope(harness: &RbacHarness) -> (String, String, Value, Value) {
    let (visible, hidden) = seed_two_groups(harness).await;
    let (status, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{hidden}/sources"),
            Some(json!({
                "name": "restricted source",
                "source_kind": "MANUAL",
                "manual_content": "restricted.example.test\n"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, exclusion) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "restricted exclusion"})),
        )
        .await;
    let (_, daughter) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({"name": "Endpoint reader", "permissions": [
                {"list_group_id": visible, "can_export": true, "can_manage_sources": false}
            ]})),
        )
        .await;
    (visible, hidden, exclusion, daughter)
}

#[tokio::test]
async fn squid_family_routes_headers_exclusions_403_precedence_and_export_dir() {
    let export_tmp = tempfile::tempdir().expect("export tempdir");
    let export_dir = export_tmp.path().join("squid-exports");
    let conn = db::connect("sqlite::memory:").await.expect("connect");
    db::run_migrations(&conn).await.expect("migrate");
    let cipher = Arc::new(SecretCipher::from_hex_key(ENC_KEY).expect("cipher"));
    let now = timestamps::now_utc();
    let master_id = Uuid::new_v4();
    api_key::ActiveModel {
        id: Set(master_id),
        name: Set("System Master".to_owned()),
        prefix: Set(MASTER_KEY[..8].to_owned()),
        key_hash: Set(sha256_hex(MASTER_KEY.as_bytes())),
        signing_secret_encrypted: Set(cipher.seal(MASTER_SECRET).expect("seal")),
        bound_ips: Set(None),
        is_master: Set(true),
        is_active: Set(true),
        parent_key_id: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&conn)
    .await
    .expect("insert master");
    let cfg = RuntimeConfig {
        allow_private_feed_targets: true,
        export_dir: Some(export_dir.clone()),
        feed_rate_limit_max_requests: 200,
        ..RuntimeConfig::default()
    };
    let state = AppState::new(conn, Arc::new(cfg), cipher).expect("state");
    state.master_pin.pin_at_boot(&state.db).await.expect("pin");
    state
        .dns_cache
        .hydrate_from_db(&state.db, state.config.max_decompressed_bytes)
        .await
        .expect("hydrate");
    let harness = RbacHarness {
        state,
        master_id,
        next_signed_at: AtomicI64::new(time::OffsetDateTime::now_utc().unix_timestamp()),
    };

    let (gid_a, gid_b, src_b_id, excl_id) = seed_squid_categories_and_exclusions(&harness).await;
    let (tok_squid, tok_dot, tok_sg) =
        create_squid_family_endpoints(&harness, &gid_a, &gid_b, &excl_id).await;

    verify_squid_routes_and_headers(&harness, &tok_squid, &tok_dot, &tok_sg).await;
    assert_eq!(
        std::fs::read_to_string(export_dir.join("squid-acl.acl")).expect("bare export"),
        "example.com\nsafe.example.org\nother.example.test\n"
    );
    assert_eq!(
        std::fs::read_to_string(export_dir.join("dotted-acl.acl")).expect("dot export"),
        ".example.com\n.safe.example.org\n.other.example.test\n"
    );
    let sg_bytes = std::fs::read(export_dir.join("blocklist.tar.gz")).expect("sg export");
    let mut analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    analyzer.feed_chunk(&sg_bytes).expect("feed sg tar.gz");
    let archive = analyzer.finish().expect("finish sg tar.gz");
    assert_eq!(
        archive.tar_paths(),
        ["banlist-alpha/domains", "banlist-beta/domains"]
    );
    assert_eq!(archive.members.len(), 2);
    assert_eq!(archive.members[0], b"example.com\nsafe.example.org\n");
    assert_eq!(archive.members[1], b"sub.example.com\nother.example.test\n");

    verify_squidguard_collision_fallback_and_invalidation(&harness, &gid_a, &src_b_id, &tok_sg)
        .await;
}

async fn seed_squid_categories_and_exclusions(
    harness: &RbacHarness,
) -> (String, String, String, String) {
    let (_, ga) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({"name": "Ignored Group Alpha"})),
        )
        .await;
    let (_, gb) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({"name": "Ignored Group Beta"})),
        )
        .await;
    let gid_a = ga["id"].as_str().expect("gid_a").to_owned();
    let gid_b = gb["id"].as_str().expect("gid_b").to_owned();
    let _ = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid_a}/sources"),
            Some(json!({
                "name": "../Banlist Alpha!",
                "source_kind": "MANUAL",
                "manual_content": concat!(
                    "example.com\n",
                    "sub.example.com\n",
                    "example.org\n",
                    "app.example.org\n",
                    "updates.app.example.org\n",
                    "safe.example.org\n"
                )
            })),
        )
        .await;
    let (_, src_b) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid_b}/sources"),
            Some(json!({
                "name": "Banlist Beta",
                "source_kind": "MANUAL",
                "manual_content": "sub.example.com\nother.example.test\n"
            })),
        )
        .await;
    let src_b_id = src_b["id"].as_str().expect("src_b_id").to_owned();
    let (_, excl) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "squid-excl"})),
        )
        .await;
    let excl_id = excl["id"].as_str().expect("excl_id").to_owned();
    let _ = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{excl_id}/entries"),
            Some(json!({"domain": "app.example.org", "match_subdomains": true})),
        )
        .await;
    (gid_a, gid_b, src_b_id, excl_id)
}

async fn verify_squidguard_collision_fallback_and_invalidation(
    harness: &RbacHarness,
    gid_a: &str,
    src_b_id: &str,
    tok_sg: &str,
) {
    let app = create_app(harness.state.clone());
    let before_plain = app
        .clone()
        .oneshot(feed_request(&format!(
            "/feed/v1/{tok_sg}/onlydomains/list.txt"
        )))
        .await
        .expect("before plain");
    assert_eq!(before_plain.status(), StatusCode::OK);
    let before_plain_etag = before_plain.headers()["etag"].clone();

    let before_sg = app
        .clone()
        .oneshot(feed_request(&format!("/feed/v1/{tok_sg}/list.tar.gz")))
        .await
        .expect("before sg");
    assert_eq!(before_sg.status(), StatusCode::OK);
    let before_sg_etag = before_sg.headers()["etag"].clone();

    // Rename src_b via API -> SquidGuard ETag & tar category change, while OnlyDomains ETag stays identical.
    let (status, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/sources/{src_b_id}"),
            Some(json!({"name": "Banlist Gamma"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let after_plain = app
        .clone()
        .oneshot(feed_request(&format!(
            "/feed/v1/{tok_sg}/onlydomains/list.txt"
        )))
        .await
        .expect("after plain");
    assert_eq!(after_plain.status(), StatusCode::OK);
    assert_eq!(after_plain.headers()["etag"], before_plain_etag);

    let after_sg = app
        .clone()
        .oneshot(feed_request(&format!("/feed/v1/{tok_sg}/list.tar.gz")))
        .await
        .expect("after sg");
    assert_ne!(after_sg.headers()["etag"], before_sg_etag);
    let after_sg_bytes = axum::body::to_bytes(after_sg.into_body(), 1024 * 1024)
        .await
        .expect("sg body");
    let mut analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    analyzer.feed_chunk(&after_sg_bytes).expect("feed");
    assert_eq!(
        analyzer.finish().expect("finish").tar_paths(),
        ["banlist-alpha/domains", "banlist-gamma/domains"]
    );

    verify_squidguard_collision_and_fallback(harness, gid_a, tok_sg).await;
}

async fn verify_squidguard_collision_and_fallback(
    harness: &RbacHarness,
    gid_a: &str,
    tok_sg: &str,
) {
    let app = create_app(harness.state.clone());

    // Add a colliding source name in gid_a -> unique_slugs disambiguates both with _<id>.
    let (status, colliding) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid_a}/sources"),
            Some(json!({
                "name": "Banlist Alpha",
                "source_kind": "MANUAL",
                "manual_content": "colliding.example.net\n"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let colliding_uuid = Uuid::parse_str(colliding["id"].as_str().expect("id")).expect("uuid");
    let colliding_resp = app
        .clone()
        .oneshot(feed_request(&format!("/feed/v1/{tok_sg}/list.tar.gz")))
        .await
        .expect("colliding sg");
    let colliding_bytes = axum::body::to_bytes(colliding_resp.into_body(), 1024 * 1024)
        .await
        .expect("colliding bytes");
    let mut col_analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    col_analyzer.feed_chunk(&colliding_bytes).expect("feed");
    let col_finished = col_analyzer.finish().expect("finish");
    let col_paths = col_finished.tar_paths();
    assert!(col_paths.contains(&format!(
        "banlist-alpha_{}/domains",
        colliding_uuid.simple()
    )));
    assert!(col_paths.contains(&"banlist-gamma/domains".to_owned()));

    // Endpoint with no linked sources falls back to blocklist/domains.
    let (status, ep_empty) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name": "Empty SG", "default_format": "squidguard"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let empty_tok = ep_empty["token_secret"].as_str().expect("empty tok");
    let empty_resp = app
        .oneshot(feed_request(&format!("/feed/v1/{empty_tok}/list.tar.gz")))
        .await
        .expect("empty sg");
    let empty_bytes = axum::body::to_bytes(empty_resp.into_body(), 1024 * 1024)
        .await
        .expect("empty bytes");
    let mut empty_analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    empty_analyzer.feed_chunk(&empty_bytes).expect("feed");
    assert_eq!(
        empty_analyzer.finish().expect("finish").tar_paths(),
        ["blocklist/domains"]
    );
}

async fn create_squid_family_endpoints(
    harness: &RbacHarness,
    gid_a: &str,
    gid_b: &str,
    excl_id: &str,
) -> (String, String, String) {
    let (_, ep_squid) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "Squid ACL",
                "default_format": "opnsense-squid",
                "group_ids": [gid_a, gid_b],
                "exclusion_group_ids": [excl_id],
                "bound_ips": "127.0.0.1/32"
            })),
        )
        .await;
    assert!(
        ep_squid["feed_path"]
            .as_str()
            .expect("path")
            .ends_with("/list.acl")
    );
    let (_, ep_dot) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "Dotted ACL",
                "default_format": "dstdomain",
                "group_ids": [gid_a, gid_b],
                "exclusion_group_ids": [excl_id]
            })),
        )
        .await;
    let (_, ep_sg) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "USAGE",
                "default_format": "ut1",
                "group_ids": [gid_a, gid_b],
                "exclusion_group_ids": [excl_id]
            })),
        )
        .await;
    assert!(
        ep_sg["feed_path"]
            .as_str()
            .expect("path")
            .ends_with("/list.tar.gz")
    );
    (
        ep_squid["token_secret"].as_str().expect("t1").to_owned(),
        ep_dot["token_secret"].as_str().expect("t2").to_owned(),
        ep_sg["token_secret"].as_str().expect("t3").to_owned(),
    )
}

async fn verify_squid_routes_and_headers(
    harness: &RbacHarness,
    tok_squid: &str,
    tok_dot: &str,
    tok_sg: &str,
) {
    let denied_ip = Ipv4Addr::new(198, 51, 100, 9);
    for path in [
        format!("/feed/v1/{tok_squid}/list.txt"),
        format!("/feed/v1/{tok_squid}/list.pdf"),
        format!("/feed/v1/{tok_squid}/squid.pdf"),
        format!("/feed/v1/{tok_squid}/squid/list.doc"),
        format!("/feed/v1/{tok_squid}/squid/list.json"),
        format!("/feed/v1/{tok_squid}/squidguard/list.txt"),
    ] {
        assert_eq!(
            harness.public_get(&path, denied_ip).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            harness.public_get(&path, Ipv4Addr::LOCALHOST).await,
            StatusCode::NOT_FOUND
        );
    }
    for ok_path in [
        format!("/feed/v1/{tok_squid}/list.acl"),
        format!("/feed/v1/{tok_squid}/opnsense-squid.domains"),
        format!("/feed/v1/{tok_squid}/squid-acl/list.domains"),
        format!("/feed/v1/{tok_dot}/squid_dstdomain/list.acl?leading_dot=true"),
        format!("/feed/v1/{tok_sg}/list.tar.gz"),
        format!("/feed/v1/{tok_sg}/squidguard/list.tar.gz"),
        format!("/feed/v1/{tok_sg}/ut1.tar.gz"),
    ] {
        assert_eq!(
            harness.public_get(&ok_path, Ipv4Addr::LOCALHOST).await,
            StatusCode::OK,
            "{ok_path}"
        );
    }
    assert_eq!(
        harness
            .public_get(
                &format!("/feed/v1/{tok_dot}/squiddot/list.acl?leading_dot=false"),
                Ipv4Addr::LOCALHOST,
            )
            .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        harness
            .public_get(
                &format!("/feed/v1/{tok_squid}/onlydomains/list.txt?leading_dot=true"),
                Ipv4Addr::LOCALHOST,
            )
            .await,
        StatusCode::BAD_REQUEST
    );
}

fn assert_key_metadata_without_secrets(record: &Value, expected_count: u64) {
    assert_eq!(record["owned_endpoint_count"], expected_count);
    assert!(record.get("api_key").is_none());
    assert!(record.get("signing_secret").is_none());
}

async fn setup_daughter_with_two_endpoints(harness: &RbacHarness) -> (String, String, String) {
    let (group, _) = seed_two_groups(harness).await;
    let (status, daughter) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "Counted Daughter",
                "permissions": [{"list_group_id": group, "can_manage_sources": false, "can_export": true}]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(daughter["owned_endpoint_count"], 0);
    let daughter_id = daughter["id"].as_str().expect("daughter id").to_owned();
    let d_key = daughter["api_key"].as_str().expect("api_key").to_owned();
    let d_secret = daughter["signing_secret"]
        .as_str()
        .expect("signing_secret")
        .to_owned();

    let (_, master_ep) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({"name": "Master Owned", "group_ids": [group]})),
        )
        .await;
    let master_ep_id = master_ep["id"].as_str().expect("ep id").to_owned();
    assert_eq!(
        harness
            .signed(
                &d_key,
                &d_secret,
                Method::POST,
                "/api/endpoints",
                Some(json!({"name": "Daughter Owned", "group_ids": [group]})),
            )
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::PUT,
                &format!("/api/endpoints/{master_ep_id}/owner"),
                Some(json!({"owner_key_id": daughter_id})),
            )
            .await
            .0,
        StatusCode::OK
    );
    (daughter_id, d_key, d_secret)
}

#[tokio::test]
async fn key_metadata_reports_exact_owned_endpoint_count_and_separates_secrets() {
    let harness = RbacHarness::new(15, "").await;
    let (daughter_id, d_key, d_secret) = setup_daughter_with_two_endpoints(&harness).await;

    let (status, me) = harness
        .signed(&d_key, &d_secret, Method::GET, "/api/auth/me", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_key_metadata_without_secrets(&me, 2);

    let (status, list) = harness
        .signed(MASTER_KEY, MASTER_SECRET, Method::GET, "/api/keys", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let listed = list
        .as_array()
        .expect("keys array")
        .iter()
        .find(|item| item["id"] == daughter_id)
        .expect("daughter in list");
    assert_key_metadata_without_secrets(listed, 2);

    for method in [Method::PUT, Method::PATCH] {
        let (status, updated) = harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                method,
                &format!("/api/keys/{daughter_id}"),
                Some(json!({"name": "Counted Daughter Updated"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_key_metadata_without_secrets(&updated, 2);
    }

    assert_eq!(
        harness
            .signed(&d_key, &d_secret, Method::GET, "/api/keys", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, rotated) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/keys/{daughter_id}/rotate"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rotated["owned_endpoint_count"], 2);
    assert_ne!(rotated["api_key"].as_str(), Some(d_key.as_str()));
    assert_ne!(rotated["signing_secret"].as_str(), Some(d_secret.as_str()));
}

#[tokio::test]
async fn trusted_proxy_client_ip_resolution_fails_closed_for_bound_ips_and_audit_logs() {
    struct ProxyCase<'a> {
        label: &'a str,
        peer: Ipv4Addr,
        headers: &'a [(&'a str, &'a str)],
        expected: StatusCode,
    }

    let harness = RbacHarness::new(15, "192.0.2.0/24").await;
    let trusted_peer = Ipv4Addr::new(192, 0, 2, 10);
    let untrusted_peer = Ipv4Addr::new(203, 0, 113, 9);

    let (status, daughter) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({"name": "Bound Proxy Daughter", "bound_ips": "198.51.100.25/32"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let daughter_id = daughter["id"].as_str().expect("daughter id").to_owned();
    let d_key = daughter["api_key"].as_str().expect("api_key").to_owned();
    let d_secret = daughter["signing_secret"]
        .as_str()
        .expect("signing_secret")
        .to_owned();

    let cases = [
        ProxyCase {
            label: "malformed right-to-left XFF aborts without leaking left hop",
            peer: trusted_peer,
            headers: &[("X-Forwarded-For", "198.51.100.25, not-an-ip, 192.0.2.2")],
            expected: StatusCode::FORBIDDEN,
        },
        ProxyCase {
            label: "aborted XFF falls back to valid non-trusted X-Real-IP",
            peer: trusted_peer,
            headers: &[
                ("X-Forwarded-For", "198.51.100.25, not-an-ip, 192.0.2.2"),
                ("X-Real-IP", "198.51.100.25"),
            ],
            expected: StatusCode::OK,
        },
        ProxyCase {
            label: "conflicting X-Real-IP headers on trusted-only XFF fail closed",
            peer: trusted_peer,
            headers: &[
                ("X-Forwarded-For", "192.0.2.5"),
                ("X-Real-IP", "198.51.100.25"),
                ("X-Real-IP", "203.0.113.50"),
            ],
            expected: StatusCode::FORBIDDEN,
        },
        ProxyCase {
            label: "untrusted peer ignores XFF and X-Real-IP",
            peer: untrusted_peer,
            headers: &[
                ("X-Forwarded-For", "198.51.100.25"),
                ("X-Real-IP", "198.51.100.25"),
            ],
            expected: StatusCode::FORBIDDEN,
        },
    ];
    for case in cases {
        let (actual, _) = harness
            .signed_with_headers(
                (&d_key, &d_secret),
                Method::GET,
                "/api/auth/me",
                None,
                case.peer,
                case.headers,
            )
            .await;
        assert_eq!(actual, case.expected, "{}", case.label);
    }

    let (status, _) = harness
        .signed_with_headers(
            (MASTER_KEY, MASTER_SECRET),
            Method::PUT,
            &format!("/api/keys/{daughter_id}"),
            Some(json!({"name": "Bound Proxy Daughter 2"})),
            trusted_peer,
            &[
                ("X-Forwarded-For", "198.51.100.25, not-an-ip"),
                ("X-Real-IP", "203.0.113.40"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, logs) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            "/api/audit-logs?action_exact=KEY_UPDATE",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let latest = logs.as_array().expect("audit logs").first().expect("entry");
    assert_eq!(latest["client_ip"], "203.0.113.40");
}

#[tokio::test]
async fn exclusion_update_validates_interval_for_active_child_sources_and_defaults_unset() {
    let harness = RbacHarness::new(15, "").await;

    let (status, grp) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "interval-policy-check"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(grp["refresh_interval_seconds"].is_null());
    let grp_id = grp["id"].as_str().expect("group id").to_owned();

    // Without legacy source_url or active child sources, 0 clears the scheduled interval.
    let (status, cleared) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/exclusions/{grp_id}"),
            Some(json!({"refresh_interval_seconds": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cleared["refresh_interval_seconds"].is_null());

    // Attach an active child exclusion_source.
    let (status, src) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{grp_id}/sources"),
            Some(json!({
                "name": "active-remote-allowlist",
                "source_url": "https://feeds.example.org/allow.txt",
                "is_active": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let src_id = src["id"].as_str().expect("source id").to_owned();

    // Active child source rejects intervals < 60 (including 0) fail-closed.
    for invalid_interval in [0, 59] {
        let (status, err_body) = harness
            .signed(
                MASTER_KEY,
                MASTER_SECRET,
                Method::PUT,
                &format!("/api/exclusions/{grp_id}"),
                Some(json!({"refresh_interval_seconds": invalid_interval})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(err_body["error"].as_str().is_some());
    }

    // Omitting refresh_interval_seconds preserves the schedule (3600).
    let (status, preserved) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/exclusions/{grp_id}"),
            Some(json!({"name": "interval-policy-renamed"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preserved["refresh_interval_seconds"], 3600);

    // Supplying >= 60 updates the schedule cleanly.
    let (status, updated) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/exclusions/{grp_id}"),
            Some(json!({"refresh_interval_seconds": 120})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["refresh_interval_seconds"], 120);

    // Deactivating the child source allows 0 to clear the scheduled interval again.
    let (status, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/exclusion-sources/{src_id}"),
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, cleared_again) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/exclusions/{grp_id}"),
            Some(json!({"refresh_interval_seconds": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cleared_again["refresh_interval_seconds"].is_null());
}

#[tokio::test]
async fn exclusion_update_defaults_legacy_zero_interval_when_active_source_exists() {
    let harness = RbacHarness::new(15, "").await;
    let (status, grp) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "legacy-zero-interval"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let grp_id = grp["id"].as_str().expect("group id").to_owned();
    let grp_uuid = Uuid::parse_str(&grp_id).expect("valid group uuid");

    let (status, _) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{grp_id}/sources"),
            Some(json!({
                "name": "active-remote-allowlist",
                "source_url": "https://feeds.example.org/allow.txt",
                "is_active": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let grp_row = ExclusionGroup::find_by_id(grp_uuid)
        .one(&harness.state.db)
        .await
        .expect("query group")
        .expect("group exists");
    let mut grp_active: exclusion_group::ActiveModel = grp_row.into();
    grp_active.refresh_interval_seconds = Set(Some(0));
    grp_active
        .update(&harness.state.db)
        .await
        .expect("set legacy zero");

    let (status, defaulted_from_zero) = harness
        .signed(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/exclusions/{grp_id}"),
            Some(json!({"name": "legacy-zero-interval-updated"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(defaulted_from_zero["refresh_interval_seconds"], 3600);
}
