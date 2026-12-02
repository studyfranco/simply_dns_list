//! Ingestion resilience integration tests using `wiremock`:
//! - `POST /api/sources/test-fetch` dry-run without database side effects
//! - HTTP redirect following (up to 5 hops), >5 hop rejection, `https -> http` downgrade rejection,
//!   and SSRF rejection when `allow_private_feed_targets = false`
//! - Conditional HTTP caching (`ETag` + `Last-Modified` -> `304 Not Modified`)
//! - Last-Known-Good resilience across `500`, `404`, `410`, and `200 <html>Challenge</html>`
//! - Cold-restart boot hydration from `source_snapshots` with upstream stopped

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait, PaginatorTrait};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use simply_dns_list::config::RuntimeConfig;
use simply_dns_list::crypto::{SecretCipher, canonical_v1_payload, compute_signature, sha256_hex};
use simply_dns_list::entities::{
    api_key, exclusion_snapshot,
    prelude::{ApiKey, ExclusionSnapshot, ListSource, SourceSnapshot, SyncLog},
    source_snapshot,
};
use simply_dns_list::state::AppState;
use simply_dns_list::sync::{resolve_redirect_url, validate_feed_url};
use simply_dns_list::{create_app, db, timestamps};

const MASTER_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const MASTER_SECRET: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const ENC_KEY: &str = "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";

#[derive(Clone)]
struct ResilienceHarness {
    state: AppState,
    next_signed_at: Arc<AtomicI64>,
}

impl ResilienceHarness {
    async fn new(db_url: &str, allow_private_feed_targets: bool) -> Self {
        let cfg = RuntimeConfig {
            allow_private_feed_targets,
            feed_rate_limit_max_requests: 50,
            feed_rate_limit_window_seconds: 120,
            ..RuntimeConfig::default()
        };
        Self::with_config(db_url, cfg).await
    }

    async fn with_config(db_url: &str, cfg: RuntimeConfig) -> Self {
        let conn = db::connect(db_url).await.expect("connect db");
        db::run_migrations(&conn).await.expect("migrations");
        let cipher = Arc::new(SecretCipher::from_hex_key(ENC_KEY).expect("cipher"));

        let existing = ApiKey::find().all(&conn).await.expect("query keys");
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
            next_signed_at: Arc::new(AtomicI64::new(
                time::OffsetDateTime::now_utc().unix_timestamp(),
            )),
        }
    }

    async fn call_api(
        &self,
        http_method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let raw_bytes = match body {
            Some(val) => serde_json::to_vec(&val).expect("serialize json"),
            None => Vec::new(),
        };
        let ts = self
            .next_signed_at
            .fetch_sub(1, Ordering::Relaxed)
            .to_string();
        let payload = canonical_v1_payload(http_method.as_str(), uri, &ts, &raw_bytes);
        let sig = compute_signature(MASTER_SECRET, &payload).expect("sign");

        let mut builder = Request::builder()
            .method(http_method)
            .uri(uri)
            .header("X-API-Key", MASTER_KEY)
            .header("X-Timestamp", ts)
            .header("X-Signature-256", sig)
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                40_000,
            )));
        if !raw_bytes.is_empty() {
            builder = builder.header("Content-Type", "application/json");
        }

        let resp = create_app(self.state.clone())
            .oneshot(builder.body(Body::from(raw_bytes)).expect("request"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body bytes");
        if bytes.is_empty() {
            (status, Value::Null)
        } else {
            let parsed = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
            (status, parsed)
        }
    }

    async fn call_public(&self, uri: &str) -> (StatusCode, String) {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                50_000,
            )))
            .body(Body::empty())
            .expect("public req");
        let resp = create_app(self.state.clone())
            .oneshot(req)
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("bytes");
        (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
    }
}

#[tokio::test]
async fn test_fetch_is_pure_dry_run_with_zero_db_side_effects() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/dryrun.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("||dry1.example.com^\n||dry2.example.org^\n"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/error.html"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<!DOCTYPE html><html><body>Challenge</body></html>"),
        )
        .mount(&server)
        .await;

    let harness = ResilienceHarness::new("sqlite::memory:", true).await;

    let (st_ok, res_ok) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "source_url": format!("{}/dryrun.txt", server.uri()) })),
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(res_ok["http_status"], 200);
    assert_eq!(res_ok["detected_format"], "ADBLOCK");
    assert_eq!(res_ok["wildcard_domains_count"], 2);
    assert!(res_ok["error"].is_null());

    let (st_html, res_html) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "source_url": format!("{}/error.html", server.uri()) })),
        )
        .await;
    assert_eq!(st_html, StatusCode::OK);
    assert_eq!(res_html["total_domains_count"], 0);
    assert!(
        res_html["error"]
            .as_str()
            .expect("html error string")
            .contains("HTML/XML")
    );

    assert_eq!(
        ListSource::find()
            .count(&harness.state.db)
            .await
            .expect("count sources"),
        0
    );
    assert_eq!(
        SourceSnapshot::find()
            .count(&harness.state.db)
            .await
            .expect("count snaps"),
        0
    );
    assert_eq!(
        SyncLog::find()
            .count(&harness.state.db)
            .await
            .expect("count logs"),
        0
    );
}

#[tokio::test]
async fn test_fetch_rejects_zero_remote_domains_unless_allowed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/empty.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/invalid.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not a domain\n"))
        .mount(&server)
        .await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let diagnostic = "upstream returned 0 valid domains; verify the feed URL and parser settings or explicitly enable allow_empty";

    for (path, config, skipped, error) in [
        ("/empty.txt", None, 0, Some(diagnostic)),
        (
            "/invalid.txt",
            Some(r#"{"allow_empty":false}"#),
            1,
            Some(diagnostic),
        ),
        ("/empty.txt", Some(r#"{"allow_empty":true}"#), 0, None),
    ] {
        let mut request = json!({
            "source_url": format!("{}{path}", server.uri()),
            "parser_mode": "DOMAINS",
        });
        if let Some(config) = config {
            request["parser_config_json"] = json!(config);
        }
        let (status, result) = harness
            .call_api(Method::POST, "/api/sources/test-fetch", Some(request))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["http_status"], 200);
        assert_eq!(result["detected_format"], "DOMAINS");
        assert_eq!(result["total_domains_count"], 0);
        assert_eq!(result["skipped_lines_count"], skipped);
        assert_eq!(result["error"], json!(error));
    }

    let (status, result) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "manual_content": "# No domains\n" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["total_domains_count"], 0);
    assert_eq!(result["error"], Value::Null);
}

#[tokio::test]
async fn test_fetch_empty_csv_includes_zero_skip_breakdown() {
    use simply_dns_list::parsers::SkipBreakdown;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/empty.csv"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let (status, result) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({
                "source_url": format!("{}/empty.csv", server.uri()),
                "parser_mode": "CSV",
                "parser_config_json": "{\"allow_empty\":true}",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["http_status"], 200);
    assert_eq!(result["detected_format"], "CSV");
    assert_eq!(result["total_domains_count"], 0);
    assert_eq!(result["skipped_lines_count"], 0);
    assert_eq!(result["skip_breakdown"], json!(SkipBreakdown::default()));
    assert_eq!(result["error"], Value::Null);
}

#[tokio::test]
async fn enforces_redirect_hop_limits_https_downgrade_and_ssrf_protection() {
    let server = MockServer::start().await;

    // 5-hop chain: /hop1 -> /hop2 -> /hop3 -> /hop4 -> /hop5 -> /final (5 hops succeeds)
    for hop in 1..=4 {
        Mock::given(method("GET"))
            .and(path(format!("/hop{hop}")))
            .respond_with(
                ResponseTemplate::new(301)
                    .insert_header("Location", format!("{}/hop{}", server.uri(), hop + 1)),
            )
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/hop5"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("{}/final", server.uri())),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/final"))
        .respond_with(ResponseTemplate::new(200).set_body_string("redirected.example.com\n"))
        .mount(&server)
        .await;

    // 6-hop chain: /hop0 -> /hop1 -> ... -> /final (6 hops exceeds MAX_REDIRECTS=5)
    Mock::given(method("GET"))
        .and(path("/hop0"))
        .respond_with(
            ResponseTemplate::new(301).insert_header("Location", format!("{}/hop1", server.uri())),
        )
        .mount(&server)
        .await;

    let harness = ResilienceHarness::new("sqlite::memory:", true).await;

    let (st_5, res_5) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "source_url": format!("{}/hop1", server.uri()) })),
        )
        .await;
    assert_eq!(st_5, StatusCode::OK);
    assert_eq!(res_5["exact_domains_count"], 1);
    assert!(res_5["error"].is_null());

    let (st_6, res_6) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "source_url": format!("{}/hop0", server.uri()) })),
        )
        .await;
    assert_eq!(st_6, StatusCode::OK);
    assert_eq!(res_6["total_domains_count"], 0);
    assert!(
        res_6["error"]
            .as_str()
            .expect("redirect error")
            .contains("too many redirects")
    );

    // HTTPS -> HTTP downgrade rejection
    let https_origin = reqwest::Url::parse("https://feeds.example.com/v1/list.txt").expect("url");
    let downgrade =
        resolve_redirect_url(&https_origin, "http://feeds.example.com/v1/list.txt", true).await;
    assert_eq!(
        downgrade,
        Err("blocked redirect: refusing HTTPS-to-HTTP downgrade".to_owned())
    );

    // Same-scheme HTTPS redirect allowed when allow_private = true
    let valid_https =
        resolve_redirect_url(&https_origin, "https://feeds.example.org/v2/list.txt", true).await;
    assert!(valid_https.is_ok());

    // SSRF rejection when allow_private_feed_targets = false
    let strict_harness = ResilienceHarness::new("sqlite::memory:", false).await;
    for private_target in [
        format!("{}/final", server.uri()),
        "http://127.0.0.1/feed.txt".to_owned(),
        "http://192.0.2.1/feed.txt".to_owned(),
        "http://[2001:db8::1]/feed.txt".to_owned(),
    ] {
        assert!(validate_feed_url(&private_target, false).await.is_err());
        let (st_ssrf, _) = strict_harness
            .call_api(
                Method::POST,
                "/api/sources/test-fetch",
                Some(json!({ "source_url": private_target })),
            )
            .await;
        assert_eq!(st_ssrf, StatusCode::BAD_REQUEST);
    }
}

async fn seed_resilient_source_and_endpoint(
    harness: &ResilienceHarness,
    upstream_uri: &str,
) -> (String, String) {
    let (_, grp) = harness
        .call_api(
            Method::POST,
            "/api/groups",
            Some(json!({ "name": "resilience-group" })),
        )
        .await;
    let group_id = grp["id"].as_str().expect("group id").to_owned();

    let (src_st, src) = harness
        .call_api(
            Method::POST,
            &format!("/api/groups/{group_id}/sources"),
            Some(json!({
                "name": "resilient-source",
                "source_kind": "REMOTE_URL",
                "source_url": format!("{upstream_uri}/threat-feed.txt")
            })),
        )
        .await;
    assert_eq!(src_st, StatusCode::CREATED);
    let source_id = src["id"].as_str().expect("source id").to_owned();

    let (_, ep) = harness
        .call_api(
            Method::POST,
            "/api/endpoints",
            Some(json!({
                "name": "resilient-ep",
                "default_format": "onlydomains",
                "include_header_comments": false,
                "group_ids": [group_id]
            })),
        )
        .await;
    let token = ep["token_secret"].as_str().expect("token").to_owned();
    (source_id, token)
}

#[tokio::test]
async fn conditional_caching_and_last_known_good_resilience_across_500_404_410_and_html() {
    let server = MockServer::start().await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;

    Mock::given(method("GET"))
        .and(path("/threat-feed.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"etag-lkg-1\"")
                .insert_header("Last-Modified", "Wed, 25 Nov 2026 10:00:00 GMT")
                .set_body_string("lkg-exact.example.com\n*.lkg-wild.example.org\n"),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let (source_id, token) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;

    let (sync1_st, sync1) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(sync1_st, StatusCode::OK);
    assert_eq!(sync1["status"], "SUCCESS");
    assert_eq!(sync1["total_domains_count"], 2);

    let expected_plain = "lkg-exact.example.com\nlkg-wild.example.org\n";
    let (feed_st, feed_body) = harness
        .call_public(&format!("/feed/v1/{token}/onlydomains/list.txt"))
        .await;
    assert_eq!(feed_st, StatusCode::OK);
    assert_eq!(feed_body, expected_plain);

    Mock::given(method("GET"))
        .and(path("/threat-feed.txt"))
        .and(header("if-none-match", "\"etag-lkg-1\""))
        .and(header_exists("if-modified-since"))
        .respond_with(ResponseTemplate::new(304))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let (sync304_st, sync304) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(sync304_st, StatusCode::OK);
    assert_eq!(sync304["status"], "NOT_MODIFIED");
    assert_eq!(sync304["total_domains_count"], 2);

    for (code, body_text, expected_err_sub) in [
        (500u16, "Internal Server Error", "500"),
        (404u16, "Not Found", "404"),
        (410u16, "Gone", "410"),
        (
            200u16,
            "<html><head><title>Challenge</title></head><body>cf-browser-verification</body></html>",
            "HTML/XML",
        ),
    ] {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/threat-feed.txt"))
            .respond_with(ResponseTemplate::new(code).set_body_string(body_text))
            .mount(&server)
            .await;

        let (deg_st, deg_res) = harness
            .call_api(
                Method::POST,
                &format!("/api/sources/{source_id}/refresh"),
                None,
            )
            .await;
        assert_eq!(deg_st, StatusCode::OK);
        assert_eq!(deg_res["status"], "DEGRADED", "failed for code {code}");
        assert_eq!(deg_res["total_domains_count"], 2);
        assert!(
            deg_res["error_message"]
                .as_str()
                .expect("err msg")
                .contains(expected_err_sub)
        );

        let (_, src_info) = harness
            .call_api(Method::GET, &format!("/api/sources/{source_id}"), None)
            .await;
        assert_eq!(src_info["last_status"], "DEGRADED");

        let (still_ok, still_body) = harness
            .call_public(&format!("/feed/v1/{token}/onlydomains/list.txt"))
            .await;
        assert_eq!(still_ok, StatusCode::OK);
        assert_eq!(still_body, expected_plain);
    }

    let (logs_st, logs) = harness
        .call_api(
            Method::GET,
            &format!("/api/sync-logs?source_id={source_id}&status=DEGRADED"),
            None,
        )
        .await;
    assert_eq!(logs_st, StatusCode::OK);
    assert_eq!(logs.as_array().expect("degraded logs").len(), 4);
}

#[tokio::test]
async fn interpretation_edits_clear_validators_and_unsolicited_304_preserves_lkg() {
    let server = MockServer::start().await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let (source_id, token) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    let source = format!("/api/sources/{source_id}");
    let refresh = format!("{source}/refresh");
    for edit in [
        json!({"parser_mode": "DOMAINS"}),
        json!({"parser_config_json": "{\"headers\":{\"X-Example\":\"feed\"}}"}),
        json!({"user_agent": "dns-test-agent"}),
    ] {
        server.reset().await;
        Mock::given(path("/threat-feed.txt"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"stored-v1\"")
                    .insert_header("Last-Modified", "Wed, 25 Nov 2026 10:00:00 GMT")
                    .set_body_string("anchor.example.com\n"),
            )
            .mount(&server)
            .await;
        let (status, summary) = harness.call_api(Method::POST, &refresh, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(summary["status"], "SUCCESS");

        let (status, _) = harness.call_api(Method::PUT, &source, Some(edit)).await;
        assert_eq!(status, StatusCode::OK);
        server.reset().await;
        Mock::given(path("/threat-feed.txt"))
            .respond_with(ResponseTemplate::new(304))
            .expect(1)
            .mount(&server)
            .await;
        let (_, summary) = harness.call_api(Method::POST, &refresh, None).await;
        assert_eq!(summary["status"], "DEGRADED");
        assert!(
            summary["error_message"]
                .as_str()
                .expect("message")
                .contains("without conditional headers")
        );
        let requests = server.received_requests().await.expect("upstream requests");
        let upstream_headers = &requests.first().expect("request").headers;
        assert!(!upstream_headers.contains_key("if-none-match"));
        assert!(!upstream_headers.contains_key("if-modified-since"));
    }
    let (status, body) = harness
        .call_public(&format!("/feed/v1/{token}/list.txt"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "anchor.example.com\n");
}

#[tokio::test]
async fn overlapping_refreshes_share_the_source_and_exclusion_reservations() {
    use std::time::Duration;
    use tokio::sync::Notify;

    let server = MockServer::start().await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let (source_id, _) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    let source = ListSource::find_by_id(Uuid::parse_str(&source_id).expect("UUID"))
        .one(&harness.state.db)
        .await
        .expect("query")
        .expect("source");
    let (created, exclusion) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "concurrent-exclusion",
                "source_url": format!("{}/threat-feed.txt", server.uri())
            })),
        )
        .await;
    assert_eq!(created, StatusCode::CREATED);
    let exclusion_id = exclusion["id"].as_str().expect("exclusion ID");
    let exclusion_refresh = format!("/api/exclusions/{exclusion_id}/refresh");

    for (first_path, concurrent_path) in [
        (
            format!("/api/groups/{}/refresh", source.group_id),
            format!("/api/sources/{source_id}/refresh"),
        ),
        (exclusion_refresh.clone(), exclusion_refresh),
    ] {
        server.reset().await;
        let arrived = Arc::new(Notify::new());
        let notify = Arc::clone(&arrived);
        Mock::given(path("/threat-feed.txt"))
            .respond_with(move |_: &wiremock::Request| {
                notify.notify_one();
                ResponseTemplate::new(200)
                    .set_body_string("anchor.example.com\n")
                    .set_delay(Duration::from_secs(2))
            })
            .expect(1)
            .mount(&server)
            .await;
        let first_harness = harness.clone();
        let first = tokio::spawn(async move {
            first_harness
                .call_api(Method::POST, &first_path, None)
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("first request reached upstream");
        let (status, _) = harness.call_api(Method::POST, &concurrent_path, None).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, summary) = first.await.expect("first refresh finished");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(summary["status"], "SUCCESS");
        server.verify().await;
    }
}

#[tokio::test]
async fn corrupt_snapshot_content_or_counts_keep_readiness_closed() {
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let server = MockServer::start().await;
    Mock::given(path("/threat-feed.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("lkg.example.com\n"))
        .mount(&server)
        .await;
    let (source_id, _) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    let (_, summary) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(summary["status"], "SUCCESS");

    let db = &harness.state.db;
    let id = Uuid::parse_str(&source_id).expect("source id");
    let source = SourceSnapshot::find_by_id(id)
        .one(db)
        .await
        .expect("query")
        .expect("snapshot");
    let mut corrupt: source_snapshot::ActiveModel = source.clone().into();
    corrupt.content_sha256 = Set("0".repeat(64));
    corrupt.update(db).await.expect("corrupt digest");
    assert_hydration_failure(&harness).await;

    let mut corrupt: source_snapshot::ActiveModel = source.clone().into();
    corrupt.content_sha256 = Set(source.content_sha256);
    corrupt.exact_count = Set(2);
    corrupt.update(db).await.expect("corrupt source count");
    assert_hydration_failure(&harness).await;
    let mut repair: source_snapshot::ActiveModel = SourceSnapshot::find_by_id(id)
        .one(db)
        .await
        .expect("query")
        .expect("snapshot")
        .into();
    repair.exact_count = Set(source.exact_count);
    repair.update(db).await.expect("repair source count");

    let (_, exclusion) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "remote-exclusion", "is_global": true,
                "source_url": format!("{}/threat-feed.txt", server.uri())
            })),
        )
        .await;
    let exclusion_id = exclusion["id"].as_str().expect("exclusion id");
    let (_, summary) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{exclusion_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(summary["status"], "SUCCESS");
    let id = Uuid::parse_str(exclusion_id).expect("UUID");
    let snapshot = ExclusionSnapshot::find_by_id(id)
        .one(db)
        .await
        .expect("query")
        .expect("exclusion snapshot");

    let mut corrupt: exclusion_snapshot::ActiveModel = snapshot.clone().into();
    corrupt.entry_count = Set(2);
    corrupt.update(db).await.expect("corrupt exclusion count");
    assert_hydration_failure(&harness).await;

    let mut corrupt: exclusion_snapshot::ActiveModel = snapshot.clone().into();
    corrupt.entry_count = Set(snapshot.entry_count);
    corrupt.snapshot_gzip = Set(Vec::new());
    corrupt
        .update(db)
        .await
        .expect("remove exclusion gzip data");
    assert_hydration_failure(&harness).await;
}

async fn assert_hydration_failure(harness: &ResilienceHarness) {
    let state = &harness.state;
    assert!(
        state
            .dns_cache
            .hydrate_from_db(&state.db, state.config.max_decompressed_bytes)
            .await
            .is_err()
    );
    assert_eq!(
        harness.call_public("/ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn boot_hydration_restores_snapshots_immediately_with_upstream_stopped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("hydration.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/boot-feed.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("boot-exact.example.com\n*.boot-wild.example.org\n"),
        )
        .mount(&server)
        .await;

    let token = {
        let harness = ResilienceHarness::new(&db_url, true).await;
        let (_, grp) = harness
            .call_api(
                Method::POST,
                "/api/groups",
                Some(json!({ "name": "boot-group" })),
            )
            .await;
        let group_id = grp["id"].as_str().expect("gid").to_owned();

        let _ = harness
            .call_api(
                Method::POST,
                &format!("/api/groups/{group_id}/sources"),
                Some(json!({
                    "name": "boot-remote",
                    "source_kind": "REMOTE_URL",
                    "source_url": format!("{}/boot-feed.txt", server.uri())
                })),
            )
            .await;

        let (ref_st, ref_res) = harness
            .call_api(
                Method::POST,
                &format!("/api/groups/{group_id}/refresh"),
                None,
            )
            .await;
        assert_eq!(ref_st, StatusCode::OK);
        assert_eq!(ref_res["status"], "SUCCESS");

        let (_, ep) = harness
            .call_api(
                Method::POST,
                "/api/endpoints",
                Some(json!({
                    "name": "boot-endpoint",
                    "default_format": "onlydomains",
                    "include_header_comments": false,
                    "group_ids": [group_id]
                })),
            )
            .await;
        ep["token_secret"].as_str().expect("token").to_owned()
    };

    // Stop mock upstream before cold restart
    drop(server);

    let restarted = ResilienceHarness::new(&db_url, true).await;
    let (ready_st, ready_body) = restarted.call_public("/ready").await;
    assert_eq!(ready_st, StatusCode::OK);
    let ready_json: Value = serde_json::from_str(&ready_body).expect("ready json");
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["hydrated"], true);

    let (txt_st, txt_body) = restarted
        .call_public(&format!("/feed/v1/{token}/onlydomains/list.txt"))
        .await;
    assert_eq!(txt_st, StatusCode::OK);
    assert_eq!(txt_body, "boot-exact.example.com\nboot-wild.example.org\n");

    let (cd_st, cd_body) = restarted
        .call_public(&format!("/feed/v1/{token}/controld/list.json"))
        .await;
    assert_eq!(cd_st, StatusCode::OK);
    let cd_json: Value = serde_json::from_str(&cd_body).expect("controld json");
    assert_eq!(cd_json["group"]["group"], "boot-endpoint");
    assert_eq!(cd_json["rules"][0]["PK"], "boot-exact.example.com");
    assert_eq!(cd_json["rules"][1]["PK"], "boot-wild.example.org");
}

#[tokio::test]
async fn transient_mid_body_tcp_drop_retries_to_success_while_persistent_cut_preserves_lkg() {
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind raw tcp");
    let addr = listener.local_addr().expect("local addr");
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);

    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Attempt 1 (flaky): claim 4096 bytes in Content-Length, send partial line, drop TCP socket.
                let partial = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Length: 4096\r\n",
                    "Connection: close\r\n\r\n",
                    "flaky-partial-cut.example.com\n"
                );
                let _ = stream.write_all(partial.as_bytes()).await;
            } else if n == 1 {
                // Attempt 2 (retry): return full valid body matching Content-Length.
                let body = "flaky-recovered.example.com\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                // Subsequent refreshes: persistent mid-body TCP cut on every attempt.
                let cut = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Length: 8192\r\n",
                    "Connection: close\r\n\r\n",
                    "persistent-cut.example.org\n"
                );
                let _ = stream.write_all(cut.as_bytes()).await;
            }
            let _ = stream.shutdown().await;
        }
    });

    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let upstream_uri = format!("http://{addr}");
    let (source_id, token) = seed_resilient_source_and_endpoint(&harness, &upstream_uri).await;

    // First refresh: attempt 1 cuts mid-body, attempt 2 auto-retries and succeeds.
    let (sync1_st, sync1) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(sync1_st, StatusCode::OK);
    assert_eq!(sync1["status"], "SUCCESS");
    assert_eq!(sync1["exact_domains_count"], 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    let (feed1_st, feed1_body) = harness
        .call_public(&format!("/feed/v1/{token}/onlydomains/list.txt"))
        .await;
    assert_eq!(feed1_st, StatusCode::OK);
    assert_eq!(feed1_body, "flaky-recovered.example.com\n");

    let snapshot_id = Uuid::parse_str(&source_id).expect("source UUID");
    let snapshot = SourceSnapshot::find_by_id(snapshot_id)
        .one(&harness.state.db)
        .await
        .expect("read snapshot")
        .expect("LKG snapshot");

    // Second refresh: persistent mid-body TCP cut across all retry attempts -> DEGRADED, LKG preserved.
    let (sync2_st, sync2) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(sync2_st, StatusCode::OK);
    assert_eq!(sync2["status"], "DEGRADED");
    assert_eq!(sync2["exact_domains_count"], 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 5);

    let (feed2_st, feed2_body) = harness
        .call_public(&format!("/feed/v1/{token}/onlydomains/list.txt"))
        .await;
    assert_eq!(feed2_st, StatusCode::OK);
    assert_eq!(feed2_body, "flaky-recovered.example.com\n");
    assert_eq!(
        SourceSnapshot::find_by_id(snapshot_id)
            .one(&harness.state.db)
            .await
            .expect("read LKG after failed refresh"),
        Some(snapshot)
    );

    server_task.abort();
}

#[tokio::test]
async fn exclusion_counts_use_the_same_union_after_refresh_and_manual_edits() {
    let server = MockServer::start().await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    Mock::given(path("/allow"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"allow-v1\"")
                .set_body_string("overlap.example.org\nremote.example.org\n"),
        )
        .mount(&server)
        .await;
    let (status, group) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({"name":"union", "source_url": format!("{}/allow", server.uri())})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = group["id"].as_str().expect("id");
    let group_path = format!("/api/exclusions/{id}");
    let entries = format!("{group_path}/entries");
    let refresh = format!("{group_path}/refresh");

    let (_, first) = harness
        .call_api(
            Method::POST,
            &entries,
            Some(json!({"domains":["overlap.example.org", "manual.example.org"]})),
        )
        .await;
    assert_eq!(first["added_count"], 2);
    let (_, synced) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(synced["total_domains_count"], 3);

    server.reset().await;
    Mock::given(path("/allow"))
        .and(header("if-none-match", "\"allow-v1\""))
        .respond_with(ResponseTemplate::new(304))
        .expect(1)
        .mount(&server)
        .await;
    let (_, unchanged) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(unchanged["status"], "NOT_MODIFIED");
    assert_eq!(unchanged["total_domains_count"], 3);

    let (_, update) = harness
        .call_api(
            Method::POST,
            &entries,
            Some(json!({"domains":["remote.example.org", "new.example.org"]})),
        )
        .await;
    assert_eq!(update["added_count"], 2);
    let (_, current) = harness.call_api(Method::GET, &group_path, None).await;
    assert_eq!(current["cached_count"], 4);
}

#[tokio::test]
async fn small_remote_sources_and_allowlists_preserve_snapshots_after_sudden_drops() {
    use std::fmt::Write as _;

    let server = MockServer::start().await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;

    let mut full = String::new();
    for index in 0..11 {
        writeln!(full, "entry-{index}.example.test").expect("write fixture");
    }
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"full\"")
                .set_body_string(full),
        )
        .mount(&server)
        .await;

    let (source_id, _) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    let source_refresh = format!("/api/sources/{source_id}/refresh");
    let (status, allowlist) = harness.call_api(
        Method::POST, "/api/exclusions",
        Some(json!({"name": "small remote allowlist", "source_url": format!("{}/allow", server.uri())})),
    ).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(allowlist["allow_empty"], false);
    let allowlist_id = allowlist["id"].as_str().expect("allowlist ID");
    let allowlist_pk = Uuid::parse_str(allowlist_id).expect("allowlist UUID");
    let allowlist_path = format!("/api/exclusions/{allowlist_id}");
    let allowlist_refresh = format!("{allowlist_path}/refresh");

    for refresh in [&source_refresh, &allowlist_refresh] {
        let (_, synced) = harness.call_api(Method::POST, refresh, None).await;
        assert_eq!(synced["status"], "SUCCESS");
        assert_eq!(synced["total_domains_count"], 11);
    }
    let original = ExclusionSnapshot::find_by_id(allowlist_pk)
        .one(&harness.state.db)
        .await
        .expect("snapshot query");

    server.reset().await;
    Mock::given(method("GET"))
        .and(header("if-none-match", "\"full\""))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"partial\"")
                .set_body_string("entry-0.example.test\n"),
        )
        .expect(2)
        .mount(&server)
        .await;
    for refresh in [&source_refresh, &allowlist_refresh] {
        let (_, held) = harness.call_api(Method::POST, refresh, None).await;
        assert_eq!(held["status"], "HELD");
        assert_eq!(held["total_domains_count"], 11);
        assert!(
            held["error_message"]
                .as_str()
                .expect("hold reason")
                .contains("dropped from 11 to 1")
        );
    }

    server.reset().await;
    Mock::given(path("/allow"))
        .and(header("if-none-match", "\"full\""))
        .respond_with(ResponseTemplate::new(200).set_body_string("# empty upstream response\n"))
        .expect(2)
        .mount(&server)
        .await;
    let (_, failed) = harness
        .call_api(Method::POST, &allowlist_refresh, None)
        .await;
    assert_eq!(failed["status"], "DEGRADED");
    assert_eq!(failed["total_domains_count"], 11);
    assert_eq!(
        ExclusionSnapshot::find_by_id(allowlist_pk)
            .one(&harness.state.db)
            .await
            .expect("retained snapshot query"),
        original,
    );

    let (_, updated) = harness
        .call_api(
            Method::PUT,
            &allowlist_path,
            Some(json!({"allow_empty": true})),
        )
        .await;
    assert_eq!(updated["allow_empty"], true);
    let (_, accepted) = harness
        .call_api(Method::POST, &allowlist_refresh, None)
        .await;
    assert_eq!(accepted["status"], "SUCCESS");
    assert_eq!(accepted["total_domains_count"], 0);
}

#[tokio::test]
async fn protected_suffixes_cannot_replace_last_known_good_or_hide_a_shrink() {
    use std::fmt::Write as _;
    let server = MockServer::start().await;
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let (source_id, token) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    let source = format!("/api/sources/{source_id}");
    let refresh = format!("{source}/refresh");
    let feed = format!("/feed/v1/{token}/wildcard/list.txt");

    let mut initial = String::new();
    for i in 0..11 {
        writeln!(initial, "domain-{i}.example.test").expect("write fixture");
    }
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(initial))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let (_, synced) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(synced["status"], "SUCCESS");
    assert_eq!(synced["total_domains_count"], 11);
    let original = harness.call_public(&feed).await;
    assert_eq!(original.0, StatusCode::OK);

    let protected = ["co", "uk"].join(".");
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("*.{protected}\n")))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    let (_, degraded) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(degraded["status"], "DEGRADED");
    assert!(
        degraded["error_message"]
            .as_str()
            .expect("empty error")
            .contains("0 valid domains")
    );
    assert_eq!(harness.call_public(&feed).await, original);
    let (_, dry_run) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({
                "source_url": format!("{}/threat-feed.txt", server.uri()),
            })),
        )
        .await;
    assert!(
        dry_run["error"]
            .as_str()
            .expect("dry-run error")
            .contains("0 valid domains")
    );

    assert_eq!(dry_run["exact_domains_count"], 0);
    assert_eq!(dry_run["wildcard_domains_count"], 0);
    assert_eq!(dry_run["total_domains_count"], 0);
    assert_eq!(dry_run["exact_sample"], json!([]));
    assert_eq!(dry_run["wildcard_sample"], json!([]));
    assert_eq!(dry_run["skipped_lines_count"], 1);
    assert_eq!(dry_run["skip_breakdown"]["protected_suffixes"], 1);

    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("{protected}\ndomain-0.example.test\n")),
        )
        .mount(&server)
        .await;
    let (_, held) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(held["status"], "HELD");
    assert_eq!(held["total_domains_count"], 11);
    assert_eq!(harness.call_public(&feed).await, original);
}

#[tokio::test]
async fn remote_allowlists_apply_public_suffix_policy_before_retention_and_compilation() {
    let server = MockServer::start().await;
    let protected = "policy.example.test";
    let cfg = RuntimeConfig {
        allow_private_feed_targets: true,
        protected_suffixes: [protected.to_owned()].into(),
        ..RuntimeConfig::default()
    };
    let harness = ResilienceHarness::with_config("sqlite::memory:", cfg).await;
    let initial: Vec<_> = (0..11)
        .map(|index| format!("allowed-{index}.{protected}"))
        .collect();
    let blocked = format!("blocked.{protected}");
    let blocks = format!("{}\n{blocked}\n", initial.join("\n"));
    let (source_id, token) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    Mock::given(path("/threat-feed.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string(blocks))
        .mount(&server)
        .await;
    let (_, synced) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(synced["status"], "SUCCESS");
    let allow_url = format!("{}/allow", server.uri());
    let (status, group) = harness
        .call_api(Method::POST, "/api/exclusions",
            Some(json!({"name": "post-policy allowlist", "is_global": true, "source_url": allow_url})))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = group["id"].as_str().expect("exclusion ID");
    let id = Uuid::parse_str(id).expect("exclusion UUID");
    let refresh = format!("/api/exclusions/{id}/refresh");
    let feed = format!("/feed/v1/{token}/list.txt");

    Mock::given(path("/allow"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"before\"")
                .set_body_string(initial.join("\n")),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let (_, synced) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(synced["status"], "SUCCESS");
    assert_eq!(synced["total_domains_count"], 11);
    let original = ExclusionSnapshot::find_by_id(id)
        .one(&harness.state.db)
        .await
        .expect("snapshot");
    let expected_feed = (StatusCode::OK, format!("{blocked}\n"));
    assert_eq!(harness.call_public(&feed).await, expected_feed);

    for (payload, status, reason) in [
        (format!("*.{protected}\n"), "DEGRADED", "0 valid domains"),
        (
            format!("{protected}\n{}\n", initial[0]),
            "HELD",
            "dropped from 11 to 1",
        ),
    ] {
        Mock::given(path("/allow"))
            .and(header("if-none-match", "\"before\""))
            .respond_with(ResponseTemplate::new(200).set_body_string(payload))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        let (_, result) = harness.call_api(Method::POST, &refresh, None).await;
        assert_eq!(result["status"], status);
        assert!(
            result["error_message"]
                .as_str()
                .expect("reason")
                .contains(reason)
        );
        assert_eq!(harness.call_public(&feed).await, expected_feed);
    }
    assert_eq!(
        ExclusionSnapshot::find_by_id(id)
            .one(&harness.state.db)
            .await
            .expect("snapshot"),
        original
    );

    // Recompile an old snapshot that still contains an unfiltered suffix.
    let mut legacy = initial;
    legacy.push(protected.to_owned());
    harness
        .state
        .dns_cache
        .set_exclusion_snapshot(&harness.state.db, id, legacy)
        .await
        .expect("compile legacy snapshot");
    assert_eq!(harness.call_public(&feed).await, expected_feed);
}

#[tokio::test]
async fn remote_allowlist_scope_survives_refresh_and_hydration() {
    let harness = ResilienceHarness::new("sqlite::memory:", true).await;
    let server = MockServer::start().await;
    let (source, token) = seed_resilient_source_and_endpoint(&harness, &server.uri()).await;
    Mock::given(path("/threat-feed.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "one.example.test\nchild.one.example.test\nboth.example.test\nchild.both.example.test",
        ))
        .mount(&server)
        .await;
    Mock::given(path("/allow"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("one.example.test\nboth.example.test\n*.both.example.test"),
        )
        .mount(&server)
        .await;
    let (status, group) = harness.call_api(Method::POST, "/api/exclusions",
        Some(json!({"name":"scoped","is_global":true,"source_url":format!("{}/allow",server.uri())}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = group["id"].as_str().expect("group ID");
    for resource in [
        format!("/api/sources/{source}/refresh"),
        format!("/api/exclusions/{id}/refresh"),
    ] {
        let (_, summary) = harness.call_api(Method::POST, &resource, None).await;
        assert_eq!(summary["status"], "SUCCESS");
    }
    let feed = format!("/feed/v1/{token}/list.txt");
    let expected = (StatusCode::OK, "child.one.example.test\n".to_owned());
    assert_eq!(harness.call_public(&feed).await, expected);
    let state = &harness.state;
    state
        .dns_cache
        .hydrate_from_db(&state.db, state.config.max_decompressed_bytes)
        .await
        .expect("hydrate");
    assert_eq!(harness.call_public(&feed).await, expected);
}

#[tokio::test]
async fn min_domains_checks_effective_count_and_retains_lkg_after_restart() {
    let dir = tempfile::tempdir().expect("temporary database directory");
    let db_url = format!("sqlite://{}?mode=rwc", dir.path().join("lkg.db").display());
    let protected = "protected-floor.example.test";
    let config = RuntimeConfig {
        allow_private_feed_targets: true,
        protected_suffixes: [protected.to_owned()].into(),
        ..RuntimeConfig::default()
    };
    let harness = ResilienceHarness::with_config(&db_url, config.clone()).await;
    let upstream = MockServer::start().await;
    let (source, token) = seed_resilient_source_and_endpoint(&harness, &upstream.uri()).await;
    let source_path = format!("/api/sources/{source}");
    let refresh = format!("{source_path}/refresh");
    let feed = format!("/feed/v1/{token}/squid/list.acl");
    for invalid in ["-1", "1.5", "\"2\"", "null", "true", "18446744073709551616"] {
        let (status, _) = harness
            .call_api(
                Method::PUT,
                &source_path,
                Some(json!({
                    "parser_config_json": format!("{{\"min_domains\":{invalid}}}")
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    }
    let settings = r#"{"allow_empty":true,"allow_shrink":true,"min_domains":2}"#;
    let (status, _) = harness
        .call_api(
            Method::PUT,
            &source_path,
            Some(json!({
                "parser_config_json": settings
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("old.example.com\nold.example.org\n"),
        )
        .up_to_n_times(1)
        .mount(&upstream)
        .await;
    let (_, summary) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(summary["status"], "SUCCESS");
    let original = harness.call_public(&feed).await;
    assert_eq!(
        original,
        (
            StatusCode::OK,
            "old.example.com\nold.example.org\n".to_owned()
        )
    );

    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("new.example.org\n{protected}\n")),
        )
        .mount(&upstream)
        .await;
    let (_, summary) = harness.call_api(Method::POST, &refresh, None).await;
    assert_eq!(summary["status"], "DEGRADED");
    assert_eq!(
        summary["error_message"],
        "found 1 valid domains, below min_domains (2)"
    );
    assert_eq!(summary["total_domains_count"], 2);
    assert_eq!(harness.call_public(&feed).await, original);

    let (_, tested) = harness
        .call_api(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({
                "source_url": format!("{}/threat-feed.txt", upstream.uri()),
                "parser_config_json": settings,
            })),
        )
        .await;
    assert_eq!(tested["total_domains_count"], 1);
    assert_eq!(tested["skip_breakdown"]["protected_suffixes"], 1);
    assert_eq!(tested["error"], summary["error_message"]);

    drop(harness);
    let restarted = ResilienceHarness::with_config(&db_url, config).await;
    assert_eq!(restarted.call_public(&feed).await, original);
}

#[tokio::test]
async fn exclusion_sources_crud_lkg_is_wildcard_and_boot_hydration_union() {
    let dir = tempfile::tempdir().expect("temp db dir");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("excl_sources.db").display()
    );
    let upstream = MockServer::start().await;
    mount_multi_exclusion_upstream(&upstream).await;

    let harness = ResilienceHarness::new(&db_url, true).await;
    let (source_id, token) = seed_resilient_source_and_endpoint(&harness, &upstream.uri()).await;
    let (_, src_sync) = harness
        .call_api(
            Method::POST,
            &format!("/api/sources/{source_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(src_sync["status"], "SUCCESS");

    let (excl_id, src1_id, src2_id) =
        seed_multi_source_exclusion_group(&harness, &upstream.uri()).await;
    verify_exclusion_sources_union_and_lkg(&harness, &upstream, &excl_id, &src1_id, &token).await;

    // Cold restart with upstream stopped hydrates manual + legacy + exclusion_source_snapshots union.
    let db_conn = harness.state.db.clone();
    drop(harness);
    db_conn.close().await.expect("close db");
    drop(upstream);

    let restarted = ResilienceHarness::new(&db_url, true).await;
    let feed_uri = format!("/feed/v1/{token}/list.txt");
    assert_eq!(
        restarted.call_public(&feed_uri).await,
        (
            StatusCode::OK,
            "child.manual-exact.example.com\nkeep-blocked.example.test\n".to_owned(),
        )
    );
    verify_exclusion_source_toggle_and_delete(&restarted, &excl_id, &src2_id, &feed_uri).await;
}

async fn seed_multi_source_exclusion_group(
    harness: &ResilienceHarness,
    upstream_uri: &str,
) -> (String, String, String) {
    // Create global exclusion group with legacy source_url + manual entry using is_wildcard alias.
    let (status, excl_grp) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "multi-source-allowlist",
                "is_global": true,
                "source_url": format!("{upstream_uri}/legacy-allow.txt")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let excl_id = excl_grp["id"].as_str().expect("excl_id").to_owned();

    let (status, manual_resp) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{excl_id}/entries"),
            Some(json!({
                "domain": "manual-exact.example.com",
                "is_wildcard": false
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(manual_resp["entries"][0]["match_subdomains"], false);

    let (_, legacy_sync) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{excl_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(legacy_sync["status"], "SUCCESS");

    // Add two child exclusion_sources under /api/exclusions/{id}/sources.
    let (status, src1) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{excl_id}/sources"),
            Some(json!({
                "name": "remote-src-1",
                "source_url": format!("{upstream_uri}/src1-allow.txt"),
                "parser_mode": "WILDCARD",
                "auth_header_name": "X-Allow-Auth",
                "auth_header_value": "secret-token-value"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(src1["has_source_url"], true);
    assert_eq!(src1["has_auth_header"], true);
    assert_eq!(src1["auth_header_name"], "X-Allow-Auth");
    assert!(src1.get("auth_header_value").is_none());
    let src1_id = src1["id"].as_str().expect("src1_id").to_owned();

    let (status, src2) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{excl_id}/sources"),
            Some(json!({
                "name": "remote-src-2",
                "source_url": format!("{upstream_uri}/src2-allow.txt")
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let src2_id = src2["id"].as_str().expect("src2_id").to_owned();

    for sid in [&src1_id, &src2_id] {
        let (st, summary) = harness
            .call_api(
                Method::POST,
                &format!("/api/exclusion-sources/{sid}/refresh"),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(summary["status"], "SUCCESS");
    }
    (excl_id, src1_id, src2_id)
}

async fn verify_exclusion_sources_union_and_lkg(
    harness: &ResilienceHarness,
    upstream: &MockServer,
    excl_id: &str,
    src1_id: &str,
    token: &str,
) {
    // Verify list, get, and group detail cached_count union (4 unique domains across manual, legacy, src1, src2).
    let (status, listed) = harness
        .call_api(
            Method::GET,
            &format!("/api/exclusions/{excl_id}/sources"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().expect("sources").len(), 2);

    let (status, got_src1) = harness
        .call_api(
            Method::GET,
            &format!("/api/exclusion-sources/{src1_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got_src1["cached_count"], 1);
    assert_eq!(got_src1["last_status"], "SUCCESS");

    let (_, detail) = harness
        .call_api(Method::GET, &format!("/api/exclusions/{excl_id}"), None)
        .await;
    assert_eq!(detail["cached_count"], 4);
    assert_eq!(detail["source_count"], 2);
    assert_eq!(detail["active_source_count"], 2);
    assert_eq!(
        detail["sources"].as_array().expect("detail sources").len(),
        2
    );

    // Feed reflects union: manual-exact omitted (child kept), legacy omitted, *.src1 omitted, src2 omitted.
    let feed_uri = format!("/feed/v1/{token}/list.txt");
    let expected_feed = (
        StatusCode::OK,
        "child.manual-exact.example.com\nkeep-blocked.example.test\n".to_owned(),
    );
    assert_eq!(harness.call_public(&feed_uri).await, expected_feed);

    // Upstream failure (500) on src1 preserves LKG snapshot and records DEGRADED.
    upstream.reset().await;
    Mock::given(method("GET"))
        .and(path("/src1-allow.txt"))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
        .mount(upstream)
        .await;
    let (status, degraded) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusion-sources/{src1_id}/refresh"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(degraded["status"], "DEGRADED");
    assert_eq!(degraded["total_domains_count"], 1);
    assert_eq!(harness.call_public(&feed_uri).await, expected_feed);
}

async fn mount_multi_exclusion_upstream(upstream: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/threat-feed.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string(concat!(
            "manual-exact.example.com\n",
            "child.manual-exact.example.com\n",
            "legacy-allow.example.org\n",
            "src1-allow.example.net\n",
            "child.src1-allow.example.net\n",
            "src2-allow.example.test\n",
            "keep-blocked.example.test\n",
        )))
        .mount(upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/legacy-allow.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("legacy-allow.example.org\n"))
        .mount(upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/src1-allow.txt"))
        .and(header("X-Allow-Auth", "secret-token-value"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"src1-v1\"")
                .set_body_string("*.src1-allow.example.net\n"),
        )
        .mount(upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/src2-allow.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("src2-allow.example.test\n"))
        .mount(upstream)
        .await;
}

async fn verify_exclusion_source_toggle_and_delete(
    restarted: &ResilienceHarness,
    excl_id: &str,
    src2_id: &str,
    feed_uri: &str,
) {
    let (status, updated_src2) = restarted
        .call_api(
            Method::PUT,
            &format!("/api/exclusion-sources/{src2_id}"),
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated_src2["is_active"], false);
    let (_, detail_after_disable) = restarted
        .call_api(Method::GET, &format!("/api/exclusions/{excl_id}"), None)
        .await;
    assert_eq!(detail_after_disable["cached_count"], 3);
    assert_eq!(detail_after_disable["active_source_count"], 1);
    assert_eq!(
        restarted.call_public(feed_uri).await,
        (
            StatusCode::OK,
            "child.manual-exact.example.com\nkeep-blocked.example.test\nsrc2-allow.example.test\n"
                .to_owned(),
        )
    );

    let (status, _) = restarted
        .call_api(
            Method::DELETE,
            &format!("/api/exclusion-sources/{src2_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = restarted
        .call_api(
            Method::GET,
            &format!("/api/exclusion-sources/{src2_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn activating_inactive_exclusion_source_initializes_parent_refresh_schedule() {
    let dir = tempfile::tempdir().expect("temp db dir");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("excl_activate_schedule.db").display()
    );
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/allow.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("allow.example.com\n"))
        .mount(&upstream)
        .await;

    let harness = ResilienceHarness::new(&db_url, true).await;
    let (status, excl_grp) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "scheduled-on-activate",
                "is_global": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(excl_grp["refresh_interval_seconds"].is_null());
    assert!(excl_grp["next_refresh_at"].is_null());
    let excl_id = excl_grp["id"].as_str().expect("excl_id");

    let (status, src) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{excl_id}/sources"),
            Some(json!({
                "name": "initially-inactive",
                "source_url": format!("{}/allow.txt", upstream.uri()),
                "is_active": false
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(src["is_active"], false);
    let src_id = src["id"].as_str().expect("src_id");

    let (status, grp_before) = harness
        .call_api(Method::GET, &format!("/api/exclusions/{excl_id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(grp_before["refresh_interval_seconds"].is_null());
    assert!(grp_before["next_refresh_at"].is_null());

    let (status, updated) = harness
        .call_api(
            Method::PUT,
            &format!("/api/exclusion-sources/{src_id}"),
            Some(json!({ "is_active": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["is_active"], true);

    let (status, grp_after) = harness
        .call_api(Method::GET, &format!("/api/exclusions/{excl_id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(grp_after["refresh_interval_seconds"], 3600);
    assert!(grp_after["next_refresh_at"].as_str().is_some());
}

#[tokio::test]
async fn ensure_group_refresh_scheduled_respects_explicit_interval_and_active_flag() {
    let dir = tempfile::tempdir().expect("temp db dir");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("excl_explicit_interval.db").display()
    );
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/allow.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("allow.example.com\n"))
        .mount(&upstream)
        .await;

    let harness = ResilienceHarness::new(&db_url, true).await;

    // Active group with explicit refresh_interval_seconds and no source_url -> next_refresh_at: None.
    let (status, active_grp) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "active-explicit-interval",
                "is_global": true,
                "is_active": true,
                "refresh_interval_seconds": 600
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(active_grp["refresh_interval_seconds"], 600);
    assert!(active_grp["next_refresh_at"].is_null());
    let active_id = active_grp["id"].as_str().expect("active_id");

    let (status, _) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{active_id}/sources"),
            Some(json!({
                "name": "active-child",
                "source_url": format!("{}/allow.txt", upstream.uri()),
                "is_active": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, active_after) = harness
        .call_api(Method::GET, &format!("/api/exclusions/{active_id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(active_after["refresh_interval_seconds"], 600);
    assert!(active_after["next_refresh_at"].as_str().is_some());

    // Inactive group keeps next_refresh_at: None even when an active exclusion_source is attached.
    let (status, inactive_grp) = harness
        .call_api(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "inactive-group",
                "is_global": true,
                "is_active": false,
                "refresh_interval_seconds": 600
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(inactive_grp["next_refresh_at"].is_null());
    let inactive_id = inactive_grp["id"].as_str().expect("inactive_id");

    let (status, _) = harness
        .call_api(
            Method::POST,
            &format!("/api/exclusions/{inactive_id}/sources"),
            Some(json!({
                "name": "active-child-on-inactive-grp",
                "source_url": format!("{}/allow.txt", upstream.uri()),
                "is_active": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, inactive_after) = harness
        .call_api(Method::GET, &format!("/api/exclusions/{inactive_id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inactive_after["refresh_interval_seconds"], 600);
    assert!(inactive_after["next_refresh_at"].is_null());
}
