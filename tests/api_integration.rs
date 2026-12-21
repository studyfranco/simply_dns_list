//! Comprehensive end-to-end router, RBAC, decompression, parser, exclusion, 11-renderer,
//! Last-Known-Good, rate-limiting, and restart-hydration integration tests.

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use bzip2::write::BzEncoder;
use flate2::Compression;
use flate2::write::GzEncoder;
use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use simply_dns_list::config::RuntimeConfig;
use simply_dns_list::crypto::{SecretCipher, canonical_v1_payload, compute_signature, sha256_hex};
use simply_dns_list::entities::api_key;
use simply_dns_list::state::AppState;
use simply_dns_list::{create_app, db, timestamps};

const MASTER_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const MASTER_SECRET: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const ENC_KEY: &str = "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";
const LIFECYCLE_PLAIN_FEED: &str = concat!(
    "ads.example.com\n",
    "child.exactparent.example.com\n",
    "exactparent.example.com\n",
    "login.phish.example.net\n",
    "sub.ads.example.com\n",
);

struct TestHarness {
    state: AppState,
    next_signed_at: AtomicI64,
}

impl TestHarness {
    async fn new(db_url: &str, max_requests: u32) -> Self {
        let conn = db::connect(db_url).await.expect("connect db");
        db::run_migrations(&conn).await.expect("migrations");
        let cipher = Arc::new(SecretCipher::from_hex_key(ENC_KEY).expect("valid enc key"));

        let existing = simply_dns_list::entities::prelude::ApiKey::find()
            .all(&conn)
            .await
            .expect("list keys");
        if !existing.iter().any(|k| k.is_master) {
            let now = timestamps::now_utc();
            api_key::ActiveModel {
                id: Set(Uuid::new_v4()),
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
        }

        let cfg = RuntimeConfig {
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
            next_signed_at: AtomicI64::new(time::OffsetDateTime::now_utc().unix_timestamp()),
        }
    }

    async fn signed_call(
        &self,
        key: &str,
        secret: &str,
        http_method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let raw_bytes = match body {
            Some(val) => serde_json::to_vec(&val).expect("json vec"),
            None => Vec::new(),
        };
        let ts = self
            .next_signed_at
            .fetch_sub(1, Ordering::Relaxed)
            .to_string();
        let payload = canonical_v1_payload(http_method.as_str(), uri, &ts, &raw_bytes);
        let sig = compute_signature(secret, &payload).expect("hmac");

        let mut builder = Request::builder()
            .method(http_method)
            .uri(uri)
            .header("X-API-Key", key)
            .header("X-Timestamp", ts)
            .header("X-Signature-256", sig)
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                45_000,
            )));
        if !raw_bytes.is_empty() {
            builder = builder.header("Content-Type", "application/json");
        }

        let resp = create_app(self.state.clone())
            .oneshot(builder.body(Body::from(raw_bytes)).expect("req"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("resp bytes");
        if bytes.is_empty() {
            (status, Value::Null)
        } else {
            let json_val = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
            (status, json_val)
        }
    }

    async fn public_get(
        &self,
        uri: &str,
        peer_ip: Ipv4Addr,
        if_none_match: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        self.public_get_with_validators(uri, peer_ip, if_none_match.as_slice())
            .await
    }

    async fn public_get_with_validators(
        &self,
        uri: &str,
        peer_ip: Ipv4Addr,
        if_none_match: &[&str],
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .extension(ConnectInfo(SocketAddr::new(IpAddr::V4(peer_ip), 50_000)));
        for validator in if_none_match {
            builder = builder.header("If-None-Match", *validator);
        }
        let resp = create_app(self.state.clone())
            .oneshot(builder.body(Body::empty()).expect("req"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
            .await
            .expect("bytes");
        (
            status,
            headers,
            String::from_utf8(bytes.to_vec()).expect("utf8"),
        )
    }
}

async fn mount_upstream_fixtures(mock_upstream: &MockServer) {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"[Adblock Plus]\n||ads.example.com^\n||blocked.example.org^\n")
        .expect("gz write");
    Mock::given(method("GET"))
        .and(path("/adblock.txt.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(gz.finish().expect("gz")))
        .mount(mock_upstream)
        .await;

    let mut bz = BzEncoder::new(Vec::new(), bzip2::Compression::default());
    bz.write_all(
        b"phish_id,url,phish_detail_url,online\n10,\"https://login.phish.example.net/verify?a=1,b=2\",http://phishtank.example.test/detail/10,yes\n",
    )
    .expect("bz write");
    Mock::given(method("GET"))
        .and(path("/online-valid.csv.bz2"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bz.finish().expect("bz")))
        .mount(mock_upstream)
        .await;
}

#[tokio::test]
async fn activity_and_interval_updates_recompute_list_and_allowlist_schedules() {
    let harness = TestHarness::new("sqlite::memory:", 15).await;
    let upstream = MockServer::start().await;
    Mock::given(path("/allow.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("allowed.example.org\n"))
        .mount(&upstream)
        .await;

    for (route, last_field, create) in [
        (
            "/api/groups",
            "last_refreshed_at",
            json!({"name": "scheduled-blocks", "is_active": false}),
        ),
        (
            "/api/exclusions",
            "last_synced_at",
            json!({
                "name": "scheduled-exclusions", "is_active": false,
                "source_url": format!("{}/allow.txt", upstream.uri())
            }),
        ),
    ] {
        let (status, created) = harness
            .signed_call(MASTER_KEY, MASTER_SECRET, Method::POST, route, Some(create))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["next_refresh_at"], Value::Null);
        let item = format!("{route}/{}", created["id"].as_str().expect("resource ID"));

        let (status, enabled) = harness
            .signed_call(
                MASTER_KEY,
                MASTER_SECRET,
                Method::PUT,
                &item,
                Some(json!({"is_active": true})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(enabled[last_field], Value::Null);
        assert_eq!(enabled["next_refresh_at"], enabled["updated_at"]);

        let (status, refreshed) = harness
            .signed_call(
                MASTER_KEY,
                MASTER_SECRET,
                Method::POST,
                &format!("{item}/refresh"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(refreshed["status"], "SUCCESS");

        for (edit, delay) in [
            (json!({"refresh_interval_seconds": 120}), Some(120)),
            (
                json!({"is_active": false, "refresh_interval_seconds": 240}),
                None,
            ),
            (json!({"is_active": true}), Some(240)),
        ] {
            let (status, updated) = harness
                .signed_call(MASTER_KEY, MASTER_SECRET, Method::PUT, &item, Some(edit))
                .await;
            assert_eq!(status, StatusCode::OK);
            let last = updated[last_field]
                .as_str()
                .and_then(timestamps::parse_rfc3339)
                .expect("recorded refresh");
            let expected =
                delay.map(|seconds| last.saturating_add(time::Duration::seconds(seconds)));
            let actual = updated["next_refresh_at"]
                .as_str()
                .and_then(timestamps::parse_rfc3339);
            assert_eq!(actual, expected);
        }
    }
}

async fn seed_group_sources_and_exclusions(harness: &TestHarness, upstream_uri: &str) -> String {
    let (grp_status, grp) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({
                "name": "core-threats",
                "description": "Combined ads and phishing",
                "refresh_interval_seconds": 600
            })),
        )
        .await;
    assert_eq!(grp_status, StatusCode::CREATED);
    let group_id = grp["id"].as_str().expect("group id").to_owned();

    let (test_status, test_body) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({
                "source_url": format!("{upstream_uri}/online-valid.csv.bz2")
            })),
        )
        .await;
    assert_eq!(test_status, StatusCode::OK);
    assert_eq!(test_body["detected_format"], "CSV");
    assert_eq!(test_body["exact_domains_count"], 1);

    for payload in [
        json!({
            "name": "abp-gz",
            "source_kind": "REMOTE_URL",
            "source_url": format!("{upstream_uri}/adblock.txt.gz")
        }),
        json!({
            "name": "phish-bz2",
            "source_kind": "REMOTE_URL",
            "source_url": format!("{upstream_uri}/online-valid.csv.bz2")
        }),
        json!({
            "name": "manual-hosts",
            "source_kind": "MANUAL",
            "manual_content": "0.0.0.0 sub.ads.example.com exactparent.example.com child.exactparent.example.com\n"
        }),
    ] {
        let (src_status, _) = harness
            .signed_call(
                MASTER_KEY,
                MASTER_SECRET,
                Method::POST,
                &format!("/api/groups/{group_id}/sources"),
                Some(payload),
            )
            .await;
        assert_eq!(src_status, StatusCode::CREATED);
    }

    let (refresh_status, refresh_res) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{group_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(refresh_status, StatusCode::OK);
    assert_eq!(refresh_res["status"], "SUCCESS");

    let (excl_status, excl) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({ "name": "global-allow", "is_global": true })),
        )
        .await;
    assert_eq!(excl_status, StatusCode::CREATED);
    let excl_id = excl["id"].as_str().expect("excl id");

    let (entry_status, entry_res) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{excl_id}/entries"),
            Some(json!({
                "domains": ["blocked.example.org"],
                "match_subdomains": true
            })),
        )
        .await;
    assert_eq!(entry_status, StatusCode::CREATED);
    assert_eq!(entry_res["added_count"], 1);

    group_id
}

async fn verify_all_formats_and_rate_limit(harness: &TestHarness, token: &str) {
    let peer_a = Ipv4Addr::new(198, 51, 100, 10);
    let (feed_status, feed_hdrs, feed_body) = harness
        .public_get(&format!("/feed/v1/{token}/list.txt"), peer_a, None)
        .await;
    assert_eq!(feed_status, StatusCode::OK);
    assert_eq!(feed_body, LIFECYCLE_PLAIN_FEED);

    let etag = feed_hdrs
        .get("ETag")
        .expect("etag")
        .to_str()
        .expect("etag str")
        .to_owned();
    let (not_mod_status, _, _) = harness
        .public_get(&format!("/feed/v1/{token}/list.txt"), peer_a, Some(&etag))
        .await;
    assert_eq!(not_mod_status, StatusCode::NOT_MODIFIED);

    for (idx, tag, snippet) in [
        (1u8, "adblock", "||exactparent.example.com^\n"),
        (2u8, "dnsmasq", "local=/exactparent.example.com/\n"),
        (
            3u8,
            "rpz",
            "exactparent.example.com CNAME .\n*.exactparent.example.com CNAME .\n",
        ),
        (
            4u8,
            "unbound",
            "local-zone: \"exactparent.example.com.\" always_nxdomain\n",
        ),
        (5u8, "wildcard", "*.exactparent.example.com\n"),
        (6u8, "hosts", "0.0.0.0 child.exactparent.example.com\n"),
    ] {
        let (_, _, body) = harness
            .public_get(
                &format!("/feed/v1/{token}/{tag}.txt"),
                Ipv4Addr::new(203, 0, 113, idx),
                None,
            )
            .await;
        assert!(body.contains(snippet), "format {tag} missing {snippet:?}");
        if tag == "hosts" {
            assert!(body.contains("0.0.0.0 sub.ads.example.com\n"));
        } else {
            assert!(!body.contains("child.exactparent.example.com"));
            assert!(!body.contains("sub.ads.example.com"));
        }
    }

    let (tagged_status, _, tagged_body) = harness
        .public_get(
            &format!("/feed/v1/{token}/domains/list.txt"),
            Ipv4Addr::new(203, 0, 113, 20),
            None,
        )
        .await;
    assert_eq!(tagged_status, StatusCode::OK);
    assert_eq!(tagged_body, LIFECYCLE_PLAIN_FEED);

    let throttled_ip = Ipv4Addr::new(203, 0, 113, 99);
    for _ in 0..5 {
        let (ok_st, _, _) = harness
            .public_get(&format!("/feed/v1/{token}/list.txt"), throttled_ip, None)
            .await;
        assert_eq!(ok_st, StatusCode::OK);
    }
    let (limit_status, limit_hdrs, _) = harness
        .public_get(&format!("/feed/v1/{token}/list.txt"), throttled_ip, None)
        .await;
    assert_eq!(limit_status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limit_hdrs.contains_key("Retry-After"));
}

#[tokio::test]
async fn full_lifecycle_formats_exclusions_rbac_and_cold_restart_hydration() {
    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let db_path = tmp_dir.path().join("dns_list.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let mock_upstream = MockServer::start().await;
    mount_upstream_fixtures(&mock_upstream).await;

    let harness = TestHarness::new(&db_url, 5).await;

    let (health_status, _, _) = harness
        .public_get("/health", Ipv4Addr::new(192, 0, 2, 1), None)
        .await;
    assert_eq!(health_status, StatusCode::OK);
    let (ready_status, _, ready_body) = harness
        .public_get("/ready", Ipv4Addr::new(192, 0, 2, 1), None)
        .await;
    assert_eq!(ready_status, StatusCode::OK);
    assert!(ready_body.contains("\"ready\""));

    let group_id = seed_group_sources_and_exclusions(&harness, &mock_upstream.uri()).await;

    let (dk_status, dk) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "OPNsense Exporter Key",
                "permissions": [{
                    "list_group_id": group_id,
                    "can_manage_sources": false,
                    "can_export": true
                }]
            })),
        )
        .await;
    assert_eq!(dk_status, StatusCode::CREATED);
    let daughter_id = dk["id"].as_str().expect("daughter id").to_owned();
    let daughter_key = dk["api_key"].as_str().expect("daughter key").to_owned();
    let daughter_secret = dk["signing_secret"]
        .as_str()
        .expect("daughter secret")
        .to_owned();

    let (reveal_status, reveal_body) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            &format!("/api/keys/{daughter_id}/secret"),
            None,
        )
        .await;
    assert_eq!(reveal_status, StatusCode::OK);
    assert_eq!(reveal_body["signing_secret"], daughter_secret);

    let (endpoint_status, endpoint) = harness
        .signed_call(
            &daughter_key,
            &daughter_secret,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "opnsense-unbound",
                "default_format": "onlydomains",
                "dedupe_subdomains_on_plain": false,
                "include_header_comments": false,
                "group_ids": [group_id]
            })),
        )
        .await;
    assert_eq!(endpoint_status, StatusCode::CREATED);
    let endpoint_id = endpoint["id"].as_str().expect("ep id").to_owned();
    let token = endpoint["token_secret"].as_str().expect("token").to_owned();

    verify_all_formats_and_rate_limit(&harness, &token).await;

    let (preview_status, preview_json) = harness
        .signed_call(
            &daughter_key,
            &daughter_secret,
            Method::GET,
            &format!("/api/endpoints/{endpoint_id}/preview?format=rpz&limit=10"),
            None,
        )
        .await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview_json["total_domains_count"], 3);
    assert_eq!(preview_json["excluded_count"], 1);

    verify_key_reassignment_and_logs(&harness, &daughter_id).await;

    harness
        .state
        .db
        .close()
        .await
        .expect("close old SQLite pool");
    drop(mock_upstream);

    let restarted = TestHarness::new(&db_url, 15).await;
    let (cold_status, _, cold_body) = restarted
        .public_get(
            &format!("/feed/v1/{token}/list.txt"),
            Ipv4Addr::new(192, 0, 2, 77),
            None,
        )
        .await;
    assert_eq!(cold_status, StatusCode::OK);
    assert_eq!(cold_body, LIFECYCLE_PLAIN_FEED);
}

async fn verify_key_reassignment_and_logs(harness: &TestHarness, daughter_id: &str) {
    let (del_conflict, conflict_body) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::DELETE,
            &format!("/api/keys/{daughter_id}"),
            None,
        )
        .await;
    assert_eq!(del_conflict, StatusCode::CONFLICT);
    assert_eq!(
        conflict_body["owned_endpoints"]
            .as_array()
            .expect("array")
            .len(),
        1
    );

    let (_, master_me) = harness
        .signed_call(MASTER_KEY, MASTER_SECRET, Method::GET, "/api/auth/me", None)
        .await;
    let master_uuid = master_me["id"].as_str().expect("master id");

    let (del_ok, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::DELETE,
            &format!("/api/keys/{daughter_id}?reassign_to={master_uuid}"),
            None,
        )
        .await;
    assert_eq!(del_ok, StatusCode::NO_CONTENT);

    let (settings_status, settings) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            "/api/settings",
            None,
        )
        .await;
    assert_eq!(settings_status, StatusCode::OK);
    assert_eq!(settings["endpoint_count"], 1);

    let (audit_status, audit_logs) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            "/api/audit-logs?until=2099-12-31T23:59:59Z",
            None,
        )
        .await;
    assert_eq!(audit_status, StatusCode::OK);
    assert_ne!(audit_logs.as_array().expect("audit logs").len(), 0);
}

struct SeededDmzEndpoint {
    dk_id: String,
    dk_key: String,
    dk_sec: String,
    ep_id: String,
    old_tok: String,
}

async fn seed_dmz_endpoint(harness: &TestHarness) -> SeededDmzEndpoint {
    let (_, grp) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "dmz-block" })),
        )
        .await;
    let group_id = grp["id"].as_str().expect("gid").to_owned();

    let _ = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{group_id}/sources"),
            Some(json!({
                "name": "inline",
                "source_kind": "MANUAL",
                "manual_content": "parent.example.com\nsub.parent.example.com\n"
            })),
        )
        .await;

    let (_, dk) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/keys",
            Some(json!({
                "name": "DMZ Owner",
                "permissions": [{ "list_group_id": group_id, "can_export": true }]
            })),
        )
        .await;
    let dk_id = dk["id"].as_str().expect("dk id").to_owned();
    let dk_key = dk["api_key"].as_str().expect("dk key").to_owned();
    let dk_sec = dk["signing_secret"].as_str().expect("dk sec").to_owned();

    let (_, ep) = harness
        .signed_call(
            &dk_key,
            &dk_sec,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "dmz-feed",
                "default_format": "onlydomains",
                "dedupe_subdomains_on_plain": true,
                "include_header_comments": false,
                "bound_ips": "192.0.2.0/24",
                "group_ids": [group_id]
            })),
        )
        .await;

    SeededDmzEndpoint {
        dk_id,
        dk_key,
        dk_sec,
        ep_id: ep["id"].as_str().expect("ep id").to_owned(),
        old_tok: ep["token_secret"].as_str().expect("tok").to_owned(),
    }
}

#[tokio::test]
async fn enforces_bound_ips_owner_deactivation_and_endpoint_token_rotation() {
    let harness = TestHarness::new("sqlite::memory:", 15).await;
    let seeded = seed_dmz_endpoint(&harness).await;

    let (ok_st, _, ok_body) = harness
        .public_get(
            &format!("/feed/v1/{}/list.txt", seeded.old_tok),
            Ipv4Addr::new(192, 0, 2, 55),
            None,
        )
        .await;
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_body, "parent.example.com\n");

    let (deny_st, _, _) = harness
        .public_get(
            &format!("/feed/v1/{}/list.txt", seeded.old_tok),
            Ipv4Addr::new(198, 51, 100, 55),
            None,
        )
        .await;
    assert_eq!(deny_st, StatusCode::FORBIDDEN);

    let (rot_st, rotated_ep) = harness
        .signed_call(
            &seeded.dk_key,
            &seeded.dk_sec,
            Method::POST,
            &format!("/api/endpoints/{}/rotate", seeded.ep_id),
            None,
        )
        .await;
    assert_eq!(rot_st, StatusCode::OK);
    let new_tok = rotated_ep["token_secret"]
        .as_str()
        .expect("new tok")
        .to_owned();
    assert_ne!(seeded.old_tok, new_tok);

    let (gone_st, _, _) = harness
        .public_get(
            &format!("/feed/v1/{}/list.txt", seeded.old_tok),
            Ipv4Addr::new(192, 0, 2, 55),
            None,
        )
        .await;
    assert_eq!(gone_st, StatusCode::NOT_FOUND);

    let (deact_st, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::PUT,
            &format!("/api/keys/{}", seeded.dk_id),
            Some(json!({ "is_active": false })),
        )
        .await;
    assert_eq!(deact_st, StatusCode::OK);

    let (blocked_st, _, _) = harness
        .public_get(
            &format!("/feed/v1/{new_tok}/list.txt"),
            Ipv4Addr::new(192, 0, 2, 55),
            None,
        )
        .await;
    assert_eq!(blocked_st, StatusCode::FORBIDDEN);
}

async fn seed_controld_group_and_endpoint(harness: &TestHarness) -> (String, String) {
    let (_, grp) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "controld-threats" })),
        )
        .await;
    let group_id = grp["id"].as_str().expect("group id").to_owned();

    let controld_folder = json!({
        "group": {
            "group": "Upstream Threat Folder",
            "action": { "do": 0, "status": 1 }
        },
        "rules": [
            { "PK": "*.malware.example.com", "action": { "do": 0, "status": 1 } },
            { "PK": "c2.example.org", "action": { "do": 0, "status": 1 } },
            { "PK": "allow.example.net", "action": { "do": 1, "status": 1 } },
            { "PK": "spoof.example.test", "action": { "do": 2, "status": 1 } },
            { "PK": "disabled.example.com", "action": { "do": 0, "status": 0 } }
        ]
    })
    .to_string();

    let (tf_st, tf_res) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "manual_content": controld_folder })),
        )
        .await;
    assert_eq!(tf_st, StatusCode::OK);
    assert_eq!(tf_res["detected_format"], "CONTROLD");
    assert_eq!(tf_res["wildcard_domains_count"], 2);
    assert_eq!(tf_res["exact_domains_count"], 0);
    assert_eq!(tf_res["skipped_lines_count"], 3);

    let (src_st, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{group_id}/sources"),
            Some(json!({
                "name": "controld-manual",
                "source_kind": "MANUAL",
                "parser_mode": "CONTROLD",
                "manual_content": controld_folder
            })),
        )
        .await;
    assert_eq!(src_st, StatusCode::CREATED);

    // Add a subdomain under `malware.example.com` to verify wildcard parent folding in ControlD output.
    let (sub_st, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{group_id}/sources"),
            Some(json!({
                "name": "sub-manual",
                "source_kind": "MANUAL",
                "manual_content": "sub.malware.example.com\n"
            })),
        )
        .await;
    assert_eq!(sub_st, StatusCode::CREATED);

    let (ep_st, ep) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "gateway-hybrid",
                "default_format": "onlydomains",
                "include_header_comments": true,
                "group_ids": [group_id]
            })),
        )
        .await;
    assert_eq!(ep_st, StatusCode::CREATED);
    assert_eq!(
        ep["format_paths"]["controld"],
        format!(
            "/feed/v1/{}/controld.json",
            ep["token_secret"].as_str().expect("tok")
        )
    );

    (
        ep["id"].as_str().expect("ep id").to_owned(),
        ep["token_secret"].as_str().expect("tok").to_owned(),
    )
}

#[tokio::test]
async fn controld_bidirectional_json_routes_and_scoped_rate_limiting() {
    let harness = TestHarness::new("sqlite::memory:", 5).await;
    let (ep_id, token) = seed_controld_group_and_endpoint(&harness).await;

    for uri in [
        format!("/feed/v1/{token}/controld/list.json"),
        format!("/feed/v1/{token}/controld.json"),
        format!("/feed/v1/{token}/list.json?format=controld"),
    ] {
        let (st, hdrs, body) = harness
            .public_get(&uri, Ipv4Addr::new(192, 0, 2, 120), None)
            .await;
        assert_eq!(st, StatusCode::OK, "failed on {uri}");
        assert_eq!(
            hdrs.get("Content-Type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "application/json; charset=utf-8"
        );
        let parsed: Value = serde_json::from_str(&body).expect("valid Control D JSON");
        assert_eq!(parsed["group"]["group"], "gateway-hybrid");
        assert_eq!(parsed["group"]["action"]["do"], 0);
        let rules = parsed["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["PK"], "c2.example.org");
        assert_eq!(rules[1]["PK"], "malware.example.com");
    }

    let (prev_st, prev_body) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::GET,
            &format!("/api/endpoints/{ep_id}/preview?format=controld&limit=40"),
            None,
        )
        .await;
    assert_eq!(prev_st, StatusCode::OK);
    assert_eq!(prev_body["format"], "controld");
    assert_eq!(prev_body["total_domains_count"], 2);

    // Multi-format burst from a single IP: all 8 formats succeed even though max_requests = 5.
    let firewall_ip = Ipv4Addr::new(198, 51, 100, 200);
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
        let (st, _, _) = harness
            .public_get(
                &format!("/feed/v1/{token}/{tag}/list.{ext}"),
                firewall_ip,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "multi-format reload failed for {tag}");
    }

    // Exceeding max_requests (5) for the exact same (ip, ep, controld) bucket returns 429.
    for _ in 0..4 {
        let (st, _, _) = harness
            .public_get(
                &format!("/feed/v1/{token}/controld/list.json"),
                firewall_ip,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (over_st, _, _) = harness
        .public_get(
            &format!("/feed/v1/{token}/controld/list.json"),
            firewall_ip,
            None,
        )
        .await;
    assert_eq!(over_st, StatusCode::TOO_MANY_REQUESTS);

    // Invalid-token scanning from a single IP returns 404 up to max_requests, then 429.
    let scanner_ip = Ipv4Addr::new(198, 51, 100, 201);
    for idx in 0..5 {
        let (st, _, _) = harness
            .public_get(
                &format!("/feed/v1/unknown-token-{idx}/list.json"),
                scanner_ip,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
    let (scan_throttled, _, _) = harness
        .public_get("/feed/v1/unknown-token-6/list.json", scanner_ip, None)
        .await;
    assert_eq!(scan_throttled, StatusCode::TOO_MANY_REQUESTS);
}

fn collect_quoted_call_args<'a>(source: &'a str, needle: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(pos) = rest.find(needle) {
        rest = &rest[pos + needle.len()..];
        let mut chars = rest.chars();
        let Some(quote) = chars.next() else {
            break;
        };
        if quote != '\'' && quote != '"' {
            continue;
        }
        let after_quote = chars.as_str();
        if let Some(end_idx) = after_quote.find(quote) {
            found.push(&after_quote[..end_idx]);
            rest = &after_quote[end_idx + 1..];
        }
    }
    found
}

#[test]
fn webui_static_assets_pass_oxc_ast_id_parity_and_hygiene() {
    let html = std::fs::read_to_string("static/index.html").expect("read index.html");
    let css = std::fs::read_to_string("static/style.css").expect("read style.css");
    let js = std::fs::read_to_string("static/app.js").expect("read app.js");
    let svg = std::fs::read_to_string("static/favicon.svg").expect("read favicon.svg");

    let allocator = oxc_allocator::Allocator::default();
    let parsed = oxc_parser::Parser::new(&allocator, &js, oxc_span::SourceType::cjs()).parse();
    assert_eq!(
        parsed.diagnostics.len(),
        0,
        "static/app.js has syntax diagnostics: {:?}",
        parsed.diagnostics
    );

    let mut html_ids = std::collections::HashSet::new();
    let mut scan = html.as_str();
    while let Some(idx) = scan.find("id=\"") {
        scan = &scan[idx + 4..];
        if let Some(end) = scan.find('"') {
            html_ids.insert(&scan[..end]);
            scan = &scan[end + 1..];
        }
    }

    for id in collect_quoted_call_args(&js, "el(")
        .into_iter()
        .chain(collect_quoted_call_args(&js, "getElementById("))
    {
        assert!(
            html_ids.contains(id),
            "JS references #{id} which is missing from static/index.html"
        );
    }

    for forbidden in ["fetch('/", "fetch(\"/", "fetch(`/"] {
        assert!(
            !js.contains(forbidden),
            "static/app.js contains root-relative {forbidden}"
        );
    }
    assert!(!html.contains("https://cdn."));
    assert!(!css.contains("https://"));
    assert!(svg.contains("<svg"));
}

#[tokio::test]
async fn identical_feed_bodies_have_endpoint_scoped_etags() {
    let harness = TestHarness::new("sqlite::memory:", 15).await;
    let (_, group) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({"name": "shared validator group"})),
        )
        .await;
    let group = group["id"].as_str().expect("group ID");
    let (status, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{group}/sources"),
            Some(json!({
                "name": "shared source",
                "source_kind": "MANUAL",
                "manual_content": "shared.example.test\n"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut paths = Vec::new();
    for name in ["first validator endpoint", "second validator endpoint"] {
        let (status, endpoint) = harness
            .signed_call(
                MASTER_KEY,
                MASTER_SECRET,
                Method::POST,
                "/api/endpoints",
                Some(json!({"name": name, "group_ids": [group], "include_header_comments": false})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        paths.push(
            endpoint["feed_path"]
                .as_str()
                .expect("feed path")
                .to_owned(),
        );
    }
    let ip = Ipv4Addr::LOCALHOST;
    let (status, headers, first_body) = harness.public_get(&paths[0], ip, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first_body, "shared.example.test\n");
    let first_etag = headers["etag"].to_str().expect("first ETag");
    assert_eq!(
        harness.public_get(&paths[0], ip, Some(first_etag)).await.0,
        StatusCode::NOT_MODIFIED
    );
    let validators = [
        "\"stale\"",
        &format!("\"stale,with-comma\", W/{first_etag}"),
    ];
    let (status, headers, body) = harness
        .public_get_with_validators(&paths[0], ip, &validators)
        .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert_eq!(headers["etag"], first_etag);
    assert_eq!(body, "");
    let (status, headers, second_body) = harness.public_get(&paths[1], ip, Some(first_etag)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first_body, second_body);
    assert_ne!(headers["etag"], first_etag);
    assert_eq!(
        harness
            .public_get(
                &paths[1],
                ip,
                Some(headers["etag"].to_str().expect("second ETag"))
            )
            .await
            .0,
        StatusCode::NOT_MODIFIED
    );
}

async fn send_feed_with_headers(
    harness: &TestHarness,
    uri: &str,
    peer_ip: Ipv4Addr,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .extension(ConnectInfo(SocketAddr::new(IpAddr::V4(peer_ip), 50_000)));
    for (name, val) in extra_headers {
        builder = builder.header(*name, *val);
    }
    let resp = create_app(harness.state.clone())
        .oneshot(builder.body(Body::empty()).expect("req"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .expect("bytes");
    (status, headers, bytes.to_vec())
}

async fn seed_whitelist_matrix_fixture(harness: &TestHarness) -> (String, String, String, String) {
    let (status, grp) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({"name": "matrix-group"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let gid = grp["id"].as_str().expect("gid").to_owned();

    let (status, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid}/sources"),
            Some(json!({
                "name": "matrix-src",
                "source_kind": "MANUAL",
                "manual_content": concat!(
                    "parent.example.com\n",
                    "child.parent.example.com\n",
                    "exactchild.parent.example.com\n",
                    "allow.parent.example.com\n",
                    "deep.allow.parent.example.com\n",
                    "ads.example.org\n",
                    "sub.ads.example.org\n",
                    "exactonly.example.net\n",
                    "keep.exactonly.example.net\n",
                )
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, excl) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "matrix-excl"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let eid = excl["id"].as_str().expect("eid").to_owned();

    let (status, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{eid}/entries"),
            Some(json!({"domain": "allow.parent.example.com", "is_wildcard": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{eid}/entries"),
            Some(json!({"domain": "exactchild.parent.example.com", "is_wildcard": false})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{eid}/entries"),
            Some(json!({"domain": "exactonly.example.net", "is_wildcard": false})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, ep) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "matrix-endpoint",
                "default_format": "onlydomains",
                "dedupe_subdomains_on_plain": true,
                "include_header_comments": false,
                "bound_ips": "192.0.2.1/32",
                "group_ids": [gid],
                "exclusion_group_ids": [eid]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let ep_id = ep["id"].as_str().expect("ep_id").to_owned();
    let token = ep["token_secret"].as_str().expect("token").to_owned();
    (gid, eid, ep_id, token)
}

#[tokio::test]
async fn whitelist_semantics_matrix_covers_hosts_cas_a_b_c_and_403_before_404() {
    let harness = TestHarness::new("sqlite::memory:", 60).await;
    let (_gid, _eid, _ep_id, token) = seed_whitelist_matrix_fixture(&harness).await;
    let allowed_ip = Ipv4Addr::new(192, 0, 2, 1);
    let denied_ip = Ipv4Addr::new(198, 51, 100, 99);

    // Hosts always retains explicit non-excluded subdomains even when dedupe_subdomains_on_plain=true.
    let (st, _, hosts_body) = harness
        .public_get(
            &format!("/feed/v1/{token}/hosts/list.txt"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hosts_body.contains("0.0.0.0 parent.example.com\n"));
    assert!(hosts_body.contains("0.0.0.0 child.parent.example.com\n"));
    assert!(hosts_body.contains("0.0.0.0 sub.ads.example.org\n"));
    assert!(hosts_body.contains("0.0.0.0 keep.exactonly.example.net\n"));
    assert!(!hosts_body.contains("allow.parent.example.com"));
    assert!(!hosts_body.contains("exactchild.parent.example.com"));
    assert!(!hosts_body.contains("0.0.0.0 exactonly.example.net\n"));

    verify_cas_a_native_exceptions(&harness, &token, allowed_ip).await;
    verify_cas_b_and_cas_c_variants(&harness, &token, allowed_ip, denied_ip).await;
}

async fn verify_cas_a_native_exceptions(harness: &TestHarness, token: &str, allowed_ip: Ipv4Addr) {
    let (st, _, abp) = harness
        .public_get(
            &format!("/feed/v1/{token}/adblock/list.txt"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(abp.contains("||parent.example.com^\n"));
    assert!(abp.contains("@@||allow.parent.example.com^\n"));
    assert!(abp.contains("@@||exactchild.parent.example.com^\n"));
    assert!(!abp.contains("@@|exactchild.parent.example.com^\n"));
    assert!(!abp.contains("||exactonly.example.net^"));
    assert!(abp.contains("||keep.exactonly.example.net^\n"));

    let (st, _, unbound) = harness
        .public_get(
            &format!("/feed/v1/{token}/unbound/list.txt"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(unbound.contains("local-zone: \"parent.example.com.\" always_nxdomain\n"));
    assert!(unbound.contains("local-zone: \"allow.parent.example.com.\" transparent\n"));
    assert!(unbound.contains("local-zone: \"exactchild.parent.example.com.\" transparent\n"));

    let (st, _, dnsmasq) = harness
        .public_get(
            &format!("/feed/v1/{token}/dnsmasq/list.txt"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(dnsmasq.contains("local=/parent.example.com/\n"));
    assert!(dnsmasq.contains("server=/allow.parent.example.com/#\n"));
    assert!(dnsmasq.contains("server=/exactchild.parent.example.com/#\n"));

    let (st, _, rpz) = harness
        .public_get(&format!("/feed/v1/{token}/rpz/list.txt"), allowed_ip, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rpz.contains("parent.example.com CNAME .\n*.parent.example.com CNAME .\n"));
    assert!(rpz.contains("allow.parent.example.com CNAME rpz-passthru.\n"));
    assert!(rpz.contains("*.allow.parent.example.com CNAME rpz-passthru.\n"));
    assert!(rpz.contains("exactchild.parent.example.com CNAME rpz-passthru.\n"));
    assert!(!rpz.contains("*.exactchild.parent.example.com CNAME rpz-passthru.\n"));

    let (st, _, controld) = harness
        .public_get(
            &format!("/feed/v1/{token}/controld/list.json"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let parsed: Value = serde_json::from_str(&controld).expect("controld json");
    let rules = parsed["rules"].as_array().expect("rules");
    assert!(
        rules
            .iter()
            .any(|r| r["PK"] == "parent.example.com" && r["action"]["do"] == 0)
    );
    assert!(
        rules
            .iter()
            .any(|r| r["PK"] == "allow.parent.example.com" && r["action"]["do"] == 1)
    );
    assert!(
        rules
            .iter()
            .any(|r| r["PK"] == "exactchild.parent.example.com" && r["action"]["do"] == 1)
    );
}

async fn verify_cas_b_and_cas_c_variants(
    harness: &TestHarness,
    token: &str,
    allowed_ip: Ipv4Addr,
    denied_ip: Ipv4Addr,
) {
    // Cas B: default list.txt retains blocked parent + companion exceptions.txt returns 200.
    for fmt in ["onlydomains", "wildcard"] {
        let (st, _, list_body) = harness
            .public_get(
                &format!("/feed/v1/{token}/{fmt}/list.txt"),
                allowed_ip,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let expected_parent = if fmt == "wildcard" {
            "*.parent.example.com\n"
        } else {
            "parent.example.com\n"
        };
        assert!(list_body.contains(expected_parent), "{fmt}: {list_body}");

        let (st, _, exc_body) = harness
            .public_get(
                &format!("/feed/v1/{token}/{fmt}/exceptions.txt"),
                allowed_ip,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            exc_body,
            "allow.parent.example.com\nexactchild.parent.example.com\n"
        );
    }
    let (st, _, default_exc) = harness
        .public_get(
            &format!("/feed/v1/{token}/exceptions.txt"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        default_exc,
        "allow.parent.example.com\nexactchild.parent.example.com\n"
    );

    // Companion exceptions.txt on unsupported formats returns 404 AFTER 403 bound_ips check.
    for other_fmt in [
        "adblock", "hosts", "rpz", "unbound", "dnsmasq", "controld", "squid",
    ] {
        let path = format!("/feed/v1/{token}/{other_fmt}/exceptions.txt");
        assert_eq!(
            harness.public_get(&path, denied_ip, None).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            harness.public_get(&path, allowed_ip, None).await.0,
            StatusCode::NOT_FOUND
        );
    }

    // Cas C: ?mode=standalone on onlydomains drops parent, on wildcard retains bare apex.
    let (st, _, only_standalone) = harness
        .public_get(
            &format!("/feed/v1/{token}/onlydomains/list.txt?mode=standalone"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!only_standalone.contains("\nparent.example.com\n"));
    assert!(!only_standalone.starts_with("parent.example.com\n"));
    assert!(only_standalone.contains("child.parent.example.com\n"));
    assert!(only_standalone.contains("keep.exactonly.example.net\n"));

    let (st, _, wild_standalone) = harness
        .public_get(
            &format!("/feed/v1/{token}/wildcard/list.txt?mode=standalone"),
            allowed_ip,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!wild_standalone.contains("*.parent.example.com\n"));
    assert!(wild_standalone.contains("parent.example.com\n"));
    assert!(wild_standalone.contains("*.child.parent.example.com\n"));
    assert!(wild_standalone.contains("*.keep.exactonly.example.net\n"));

    // Invalid mode, unsupported format with mode=standalone, and mode on exceptions.txt return 400.
    for bad_uri in [
        format!("/feed/v1/{token}/onlydomains/list.txt?mode=bogus"),
        format!("/feed/v1/{token}/adblock/list.txt?mode=standalone"),
        format!("/feed/v1/{token}/hosts/list.txt?mode=standalone"),
        format!("/feed/v1/{token}/squid/list.acl?mode=standalone"),
        format!("/feed/v1/{token}/onlydomains/exceptions.txt?mode=standalone"),
        format!("/feed/v1/{token}/wildcard/exceptions.txt?mode=list"),
    ] {
        assert_eq!(
            harness.public_get(&bad_uri, allowed_ip, None).await.0,
            StatusCode::BAD_REQUEST,
            "{bad_uri}"
        );
    }
}

#[tokio::test]
async fn conditional_http_cache_last_modified_vary_gzip_and_mutation_invalidation() {
    let harness = TestHarness::new("sqlite::memory:", 50).await;
    let (_gid, eid, _ep_id, token) = seed_whitelist_matrix_fixture(&harness).await;
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let plain_uri = format!("/feed/v1/{token}/onlydomains/list.txt");

    let (st, hdrs, raw_plain) = send_feed_with_headers(&harness, &plain_uri, ip, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs["vary"], "Accept-Encoding");
    assert_eq!(hdrs["cache-control"], "private, no-cache");
    assert!(!hdrs.contains_key("content-encoding"));
    let etag1 = hdrs["etag"].to_str().expect("etag").to_owned();
    let lm1 = hdrs["last-modified"]
        .to_str()
        .expect("last-modified")
        .to_owned();
    assert!(simply_dns_list::feed::parse_http_date(&lm1).is_some());

    verify_conditional_304_precedence(&harness, &plain_uri, ip, &etag1, &lm1).await;
    verify_gzip_ram_and_squidguard_no_double_gzip(&harness, &plain_uri, &token, ip, &raw_plain)
        .await;

    // Admin mutation advances revision + Last-Modified and changes ETag.
    let (st_mut, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{eid}/entries"),
            Some(json!({"domain": "ads.example.org", "is_wildcard": true})),
        )
        .await;
    assert_eq!(st_mut, StatusCode::CREATED);

    let (st_after, hdrs_after, _) =
        send_feed_with_headers(&harness, &plain_uri, ip, &[("If-Modified-Since", &lm1)]).await;
    assert_eq!(st_after, StatusCode::OK);
    let etag2 = hdrs_after["etag"].to_str().expect("etag2");
    let lm2 = hdrs_after["last-modified"].to_str().expect("lm2");
    assert_ne!(etag2, etag1);
    let dt1 = simply_dns_list::feed::parse_http_date(&lm1).expect("dt1");
    let dt2 = simply_dns_list::feed::parse_http_date(lm2).expect("dt2");
    assert!(dt2 > dt1);
    assert_eq!(
        send_feed_with_headers(&harness, &plain_uri, ip, &[("If-Modified-Since", lm2)])
            .await
            .0,
        StatusCode::NOT_MODIFIED
    );
}

async fn verify_conditional_304_precedence(
    harness: &TestHarness,
    plain_uri: &str,
    ip: Ipv4Addr,
    etag1: &str,
    lm1: &str,
) {
    let (st_inm, hdrs_inm, body_inm) =
        send_feed_with_headers(harness, plain_uri, ip, &[("If-None-Match", etag1)]).await;
    assert_eq!(st_inm, StatusCode::NOT_MODIFIED);
    assert_eq!(body_inm, [] as [u8; 0]);
    assert_eq!(hdrs_inm["vary"], "Accept-Encoding");
    assert_eq!(hdrs_inm["cache-control"], "private, no-cache");

    let (st_ims, hdrs_ims, body_ims) =
        send_feed_with_headers(harness, plain_uri, ip, &[("If-Modified-Since", lm1)]).await;
    assert_eq!(st_ims, StatusCode::NOT_MODIFIED);
    assert_eq!(body_ims, [] as [u8; 0]);
    assert_eq!(hdrs_ims["last-modified"], lm1);

    let (st_both, _, _) = send_feed_with_headers(
        harness,
        plain_uri,
        ip,
        &[("If-None-Match", "\"stale\""), ("If-Modified-Since", lm1)],
    )
    .await;
    assert_eq!(st_both, StatusCode::OK);

    let (st_old_ims, _, _) = send_feed_with_headers(
        harness,
        plain_uri,
        ip,
        &[("If-Modified-Since", "Sun, 06 Nov 1994 08:49:37 GMT")],
    )
    .await;
    assert_eq!(st_old_ims, StatusCode::OK);
}

async fn verify_gzip_ram_and_squidguard_no_double_gzip(
    harness: &TestHarness,
    plain_uri: &str,
    token: &str,
    ip: Ipv4Addr,
    raw_plain: &[u8],
) {
    use std::io::Read as _;

    let (st_gz, hdrs_gz, gz_bytes) = send_feed_with_headers(
        harness,
        plain_uri,
        ip,
        &[("Accept-Encoding", "deflate, gzip")],
    )
    .await;
    assert_eq!(st_gz, StatusCode::OK);
    assert_eq!(hdrs_gz["content-encoding"], "gzip");
    assert_eq!(hdrs_gz["vary"], "Accept-Encoding");
    let mut decoder = flate2::read::GzDecoder::new(gz_bytes.as_slice());
    let mut inflated = Vec::new();
    decoder.read_to_end(&mut inflated).expect("gunzip");
    assert_eq!(inflated, raw_plain);

    let (st_q0, hdrs_q0, q0_bytes) = send_feed_with_headers(
        harness,
        plain_uri,
        ip,
        &[("Accept-Encoding", "*;q=0.8, gzip;q=0")],
    )
    .await;
    assert_eq!(st_q0, StatusCode::OK);
    assert!(!hdrs_q0.contains_key("content-encoding"));
    assert_eq!(q0_bytes, raw_plain);

    let (st_sg, hdrs_sg, sg_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squidguard/list.tar.gz"),
        ip,
        &[("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(st_sg, StatusCode::OK);
    assert_eq!(hdrs_sg["content-type"], "application/gzip");
    assert!(!hdrs_sg.contains_key("content-encoding"));
    let mut sg_analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    sg_analyzer.feed_chunk(&sg_bytes).expect("sg tar.gz");
    assert_eq!(
        sg_analyzer.finish().expect("finish").tar_paths(),
        ["matrix-src/domains"]
    );
}

fn build_test_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    for (path, data) in entries {
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        enc.write_all(&header).expect("tar header");
        enc.write_all(data).expect("tar body");
        let pad = (512 - data.len() % 512) % 512;
        enc.write_all(&[0u8; 512][..pad]).expect("tar pad");
    }
    enc.write_all(&[0u8; 1024]).expect("tar trailer");
    enc.finish().expect("gzip finish")
}

#[tokio::test]
async fn ut1_multi_category_tar_and_squid_category_query_filter() {
    let tar_bytes = build_test_tar_gz(&[
        (
            "dest/cat-game/domains",
            b"play.example.com\nsub.play.example.com\nsafe.example.net\n",
        ),
        ("dest/cat-ads/domains", b"ads.example.org\n"),
        ("dest/README", b"ignore me\n"),
        ("dest/cat-game/usage", b"ignore me too\n"),
    ]);

    let upstream_app = axum::Router::new().route(
        "/ut1.tar.gz",
        axum::routing::get({
            let bytes = tar_bytes.clone();
            move || {
                let payload = bytes.clone();
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/gzip")],
                        payload,
                    )
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let upstream_port = listener.local_addr().expect("addr").port();
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, upstream_app).await;
    });

    let harness = TestHarness::new("sqlite::memory:", 100).await;
    let token = seed_ut1_category_endpoint(&harness, upstream_port).await;
    assert_squid_category_responses(&harness, &token).await;
    upstream_handle.abort();
}

async fn seed_ut1_category_endpoint(harness: &TestHarness, upstream_port: u16) -> String {
    let (st, grp) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/groups",
            Some(json!({"name": "ut1-group"})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let gid = grp["id"].as_str().expect("gid").to_owned();

    // Multi-category TAR source named UT1.
    let (st, src) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid}/sources"),
            Some(json!({
                "name": "UT1",
                "source_kind": "REMOTE_URL",
                "source_url": format!("http://127.0.0.1:{upstream_port}/ut1.tar.gz"),
                "parser_mode": "AUTO"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let src_id = src["id"].as_str().expect("src_id").to_owned();

    let (st, sync) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/sources/{src_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "sync failed: {sync}");
    assert_eq!(sync["status"], "SUCCESS");

    // Single-file manual source stays <source-slug>/domains.
    let (st, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/groups/{gid}/sources"),
            Some(json!({
                "name": "SingleFeed",
                "source_kind": "MANUAL",
                "manual_content": "solo.example.com\n"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Exclusion removing safe.example.net from filtered outputs as well.
    let (st, excl) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/exclusions",
            Some(json!({"name": "cat-allow", "is_global": true})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let excl_id = excl["id"].as_str().expect("excl_id").to_owned();
    let (st, _) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            &format!("/api/exclusions/{excl_id}/entries"),
            Some(json!({"domains": ["safe.example.net"], "match_subdomains": true})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, ep) = harness
        .signed_call(
            MASTER_KEY,
            MASTER_SECRET,
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "ut1-ep",
                "default_format": "squidguard",
                "group_ids": [gid]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    ep["token_secret"].as_str().expect("token").to_owned()
}

async fn assert_squid_category_responses(harness: &TestHarness, token: &str) {
    let ip = Ipv4Addr::LOCALHOST;

    // 1. Unfiltered squidguard contains ut1.cat-ads/domains, ut1.cat-game/domains, and singlefeed/domains.
    let (st, sg_hdrs, sg_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squidguard/list.tar.gz"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    analyzer.feed_chunk(&sg_bytes).expect("sg bytes");
    let parsed_sg = analyzer.finish().expect("sg finish");
    assert_eq!(
        parsed_sg.tar_paths(),
        [
            "singlefeed/domains",
            "ut1.cat-ads/domains",
            "ut1.cat-game/domains"
        ]
    );
    assert!(parsed_sg.tar_paths().iter().all(|p| {
        !p.to_ascii_lowercase().contains("readme") && !p.to_ascii_lowercase().contains("usage")
    }));
    let unfiltered_sg_etag = sg_hdrs["etag"].to_str().expect("etag").to_owned();

    // 2. Filtered squidguard (?category=UT1.cat-game case-insensitive) contains only ut1.cat-game/domains.
    let (st, tar_game_hdrs, tar_game_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squidguard/list.tar.gz?category=UT1.cat-game"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tar_game_hdrs["x-dns-domains-count"], "1");
    assert_ne!(
        tar_game_hdrs["etag"].to_str().expect("etag"),
        unfiltered_sg_etag
    );
    let mut game_analyzer = simply_dns_list::stream_analyzer::StreamAnalyzer::new(65_536);
    game_analyzer.feed_chunk(&tar_game_bytes).expect("sg game");
    assert_eq!(
        game_analyzer.finish().expect("finish").tar_paths(),
        ["ut1.cat-game/domains"]
    );

    // 3. Unfiltered vs filtered squid (exclusions + subdomain compression applied).
    let (st, acl_all_hdrs, acl_all_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squid/list.acl"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let acl_all_etag = acl_all_hdrs["etag"].to_str().expect("etag").to_owned();
    let acl_all = String::from_utf8(acl_all_bytes).expect("utf8");
    assert!(acl_all.contains("solo.example.com\n"));

    let (st, acl_game_hdrs, acl_game_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squid/list.acl?category=UT1.cat-game"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(acl_game_hdrs["x-dns-domains-count"], "1");
    assert_ne!(acl_game_hdrs["etag"].to_str().expect("etag"), acl_all_etag);
    // sub.play.example.com compressed under play.example.com; safe.example.net excluded.
    assert_eq!(
        String::from_utf8(acl_game_bytes).expect("utf8"),
        "play.example.com\n"
    );

    // 4. Comma-separated categories on squid.
    let (st, acl_multi_hdrs, acl_multi_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squid/list.acl?category=ut1.cat-game,ut1.cat-ads"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(acl_multi_hdrs["x-dns-domains-count"], "2");
    assert_eq!(
        String::from_utf8(acl_multi_bytes).expect("utf8"),
        "play.example.com\nads.example.org\n"
    );

    // 5. squiddot with ?category=UT1.cat-game prefixes leading dot.
    let (st, dot_hdrs, dot_bytes) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squiddot/list.acl?category=UT1.cat-game"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dot_hdrs["x-dns-domains-count"], "1");
    assert_eq!(
        String::from_utf8(dot_bytes).expect("utf8"),
        ".play.example.com\n"
    );

    assert_squid_category_errors(harness, token, ip).await;
}

async fn assert_squid_category_errors(harness: &TestHarness, token: &str, ip: Ipv4Addr) {
    for uri in [
        format!("/feed/v1/{token}/onlydomains/list.txt?category=ut1.cat-game"),
        format!("/feed/v1/{token}/onlydomains/exceptions.txt?category=ut1.cat-game"),
        format!("/feed/v1/{token}/squid/list.acl?category="),
        format!("/feed/v1/{token}/squid/list.acl?category=,"),
    ] {
        let (st, _, _) = send_feed_with_headers(harness, &uri, ip, &[]).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {uri}");
    }
    let (st, _, _) = send_feed_with_headers(
        harness,
        &format!("/feed/v1/{token}/squid/list.acl?category=ut1.nonexistent"),
        ip,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}
