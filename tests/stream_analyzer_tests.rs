//! Live TCP/HTTP streaming analyzer integration tests proving:
//! - Deterministic `[FLAG:...]` propagation into `TestFetchResponse.error`, `sources.last_error`,
//!   `exclusions.last_error`, and `sync_logs.error_message`
//! - Early mid-stream TCP socket drop (`bytes_sent < total_bytes`, and `bytes_sent == 0` on
//!   pre-body `Content-Type` / `Content-Length` rejections)

use std::collections::HashMap;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, Ordering},
};
use std::time::Duration;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode},
};
use bzip2::write::BzEncoder;
use flate2::{Compression, FlushCompress};
use sea_orm::{ActiveModelTrait, ActiveValue::Set};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use uuid::Uuid;

use simply_dns_list::config::RuntimeConfig;
use simply_dns_list::crypto::{SecretCipher, canonical_v1_payload, compute_signature, sha256_hex};
use simply_dns_list::entities::api_key;
use simply_dns_list::state::AppState;
use simply_dns_list::stream_analyzer::StreamFlag;
use simply_dns_list::{create_app, db, timestamps};

const MASTER_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const MASTER_SECRET: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const ENC_KEY: &str = "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";
const TEST_MAX_BYTES: u64 = 36_864;

#[derive(Clone, Debug, Default)]
struct RouteStat {
    requests: usize,
    bytes_sent: usize,
    total_bytes: usize,
    aborted_early: bool,
}

#[derive(Clone)]
struct StreamRoute {
    content_type: &'static str,
    declared_content_length: Option<u64>,
    header_wait_ms: u64,
    chunks: Vec<Vec<u8>>,
}

struct StreamHarness {
    state: AppState,
    next_ts: AtomicI64,
}

impl StreamHarness {
    async fn new() -> Self {
        let conn = db::connect("sqlite::memory:").await.expect("db");
        db::run_migrations(&conn).await.expect("migrate");
        let cipher = Arc::new(SecretCipher::from_hex_key(ENC_KEY).expect("cipher"));
        let now = timestamps::now_utc();
        api_key::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set("Master".to_owned()),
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
            max_decompressed_bytes: TEST_MAX_BYTES,
            ..RuntimeConfig::default()
        };
        let state = AppState::new(conn, Arc::new(cfg), cipher).expect("state");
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
            next_ts: AtomicI64::new(time::OffsetDateTime::now_utc().unix_timestamp()),
        }
    }

    async fn call(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let raw = body.map_or_else(Vec::new, |v| serde_json::to_vec(&v).expect("json"));
        let ts = self.next_ts.fetch_sub(1, Ordering::Relaxed).to_string();
        let sig = compute_signature(
            MASTER_SECRET,
            &canonical_v1_payload(method.as_str(), uri, &ts, &raw),
        )
        .expect("sign");
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-API-Key", MASTER_KEY)
            .header("X-Timestamp", ts)
            .header("X-Signature-256", sig)
            .extension(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                41_000,
            )));
        if !raw.is_empty() {
            req = req.header("Content-Type", "application/json");
        }
        let resp = create_app(self.state.clone())
            .oneshot(req.body(Body::from(raw)).expect("req"))
            .await
            .expect("oneshot");
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("parse json")
        };
        (st, val)
    }
}

fn build_sync_flushed_gzip(prefix: &[u8], tail_chunks: usize) -> Vec<Vec<u8>> {
    let mut header = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0x03];
    let mut comp = flate2::Compress::new(Compression::fast(), false);
    let mut crc = flate2::Crc::new();

    let mut first_block = vec![0u8; prefix.len() + 64];
    let before = comp.total_out();
    comp.compress(prefix, &mut first_block, FlushCompress::Sync)
        .expect("sync compress");
    let written = usize::try_from(comp.total_out() - before).expect("written");
    first_block.truncate(written);
    crc.update(prefix);
    header.extend_from_slice(&first_block);

    let mut chunks = vec![header];
    for idx in 0..tail_chunks {
        let mut noise = Vec::with_capacity(1024);
        let idx_u32 = u32::try_from(idx).expect("idx u32");
        for b in 0..1024u32 {
            let v =
                u8::try_from((idx_u32.wrapping_mul(131).wrapping_add(b * 17)) & 0xff).expect("u8");
            noise.push(0x21 + (v % 90));
        }
        crc.update(&noise);
        let mut out = vec![0u8; 2048];
        let b_out = comp.total_out();
        let flush = if idx + 1 == tail_chunks {
            FlushCompress::Finish
        } else {
            FlushCompress::Sync
        };
        comp.compress(&noise, &mut out, flush).expect("tail block");
        let n = usize::try_from(comp.total_out() - b_out).expect("n");
        out.truncate(n);
        if idx + 1 == tail_chunks {
            out.extend_from_slice(&crc.sum().to_le_bytes());
            out.extend_from_slice(&crc.amount().to_le_bytes());
        }
        chunks.push(out);
    }
    chunks
}

fn build_local_zip_chunks(name: &str, flags: u16, method: u16, uncomp_size: u32) -> Vec<Vec<u8>> {
    let name_b = name.as_bytes();
    let name_len = u16::try_from(name_b.len()).expect("name u16");
    let comp_size = 24 * 1024u32;
    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"PK\x03\x04");
    hdr.extend_from_slice(&20u16.to_le_bytes());
    hdr.extend_from_slice(&flags.to_le_bytes());
    hdr.extend_from_slice(&method.to_le_bytes());
    hdr.extend_from_slice(&[0u8; 8]);
    hdr.extend_from_slice(&comp_size.to_le_bytes());
    hdr.extend_from_slice(&uncomp_size.to_le_bytes());
    hdr.extend_from_slice(&name_len.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(name_b);

    let mut chunks = vec![hdr];
    for _ in 0..24 {
        chunks.push(vec![b'X'; 1024]);
    }
    chunks
}

fn insert_bomb_and_gzip_routes(routes: &mut HashMap<String, StreamRoute>) {
    let mut gz_bomb_enc = flate2::write::GzEncoder::new(Vec::new(), Compression::fast());
    gz_bomb_enc
        .write_all(&b"bomb.example.com\n".repeat(8000))
        .expect("gz bomb");
    let gz_bomb_raw = gz_bomb_enc.finish().expect("finish");
    routes.insert(
        "/gz-bomb".to_owned(),
        StreamRoute {
            content_type: "application/octet-stream",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: gz_bomb_raw.chunks(32).map(<[u8]>::to_vec).collect(),
        },
    );

    let mut bz_chunks = Vec::new();
    for _ in 0..32 {
        let mut bz = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&b"bz-bomb.example.org\n".repeat(250))
            .expect("bz");
        bz_chunks.push(bz.finish().expect("bz finish"));
    }
    routes.insert(
        "/bz2-bomb".to_owned(),
        StreamRoute {
            content_type: "application/octet-stream",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: bz_chunks,
        },
    );

    for (path, prefix) in [
        ("/gz-elf", b"\x7fELF\x02\x01\x01\x00libc.so.6\n".as_slice()),
        (
            "/gz-nested-zip",
            b"PK\x03\x04\x14\x00\x00\x00nested".as_slice(),
        ),
        (
            "/gz-html",
            b"<!DOCTYPE html><html><body>err</body></html>\n".as_slice(),
        ),
    ] {
        routes.insert(
            path.to_owned(),
            StreamRoute {
                content_type: "text/plain",
                declared_content_length: None,
                header_wait_ms: 0,
                chunks: build_sync_flushed_gzip(prefix, 20),
            },
        );
    }
}

fn zip_payload(method: zip::CompressionMethod, bytes: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        "feed.txt",
        zip::write::SimpleFileOptions::default().compression_method(method),
    )
    .expect("local ZIP header");
    zip.write_all(bytes).expect("ZIP payload");
    zip.finish().expect("ZIP directory").into_inner()
}

fn tar_member(name: &[u8], kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut tar = vec![0; 512];
    tar[..name.len()].copy_from_slice(name);
    tar[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
    tar[148..156].fill(b' ');
    tar[156] = kind;
    tar[257..265].copy_from_slice(b"ustar\x0000");
    let checksum: u32 = tar.iter().map(|&value| u32::from(value)).sum();
    tar[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    tar.extend_from_slice(payload);
    tar.resize(tar.len().next_multiple_of(512), 0);
    tar
}

fn insert_archive_payload_routes(routes: &mut HashMap<String, StreamRoute>) {
    use zip::CompressionMethod::{Deflated, Stored};
    let mut understated = zip_payload(Deflated, &b"understated.example.test\n".repeat(160));
    understated[22..26].copy_from_slice(&8u32.to_le_bytes());
    let mut zip_link = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(&mut zip_link);
    writer
        .add_symlink(
            "link.txt",
            "target.txt",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("ZIP symlink");
    writer.finish().expect("ZIP directory");
    let zip_cases = [
        ("/zip-understated", understated),
        ("/zip-symlink", zip_link.into_inner()),
        (
            "/zip-stored-nul",
            zip_payload(Stored, b"bad\0.example.test\n"),
        ),
        (
            "/zip-deflated-html",
            zip_payload(Deflated, b"<html>upstream outage</html>"),
        ),
    ];

    let tar_nul = tar_member(b"feed.txt", b'0', b"bad\0.example.test\n");
    let mut tar_understated = tar_member(b"feed.txt", b'0', b"example.test\n");
    tar_understated[600] = b'x';
    let mut many = tar_member(b"feed.txt", b'0', b"")
        .repeat(simply_dns_list::stream_analyzer::MAX_TAR_ENTRIES + 1);
    many.resize(many.len() + 1024, 0);
    let tar_cases = [
        ("/tar-symlink", tar_member(b"link", b'2', b"")),
        ("/tar-hardlink", tar_member(b"link", b'1', b"")),
        ("/tar-device", tar_member(b"device", b'3', b"")),
        (
            "/tar-path",
            tar_member(b"../feed.txt", b'0', b"bad.example.test\n"),
        ),
        ("/tar-nul", tar_nul),
        ("/tar-understated", tar_understated),
    ];
    let route = |chunks| StreamRoute {
        content_type: "application/octet-stream",
        declared_content_length: None,
        header_wait_ms: 0,
        chunks,
    };
    for (path, bytes) in zip_cases {
        let pos = bytes.len() - 22 + 16;
        let central = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("central offset"));
        let (local, footer) = bytes.split_at(usize::try_from(central).expect("central offset"));
        let (directory, eocd) = footer.split_at(footer.len() - 22);
        let mut chunks: Vec<_> = local.chunks(13).map(<[u8]>::to_vec).collect();
        chunks.extend(directory.chunks(13).map(<[u8]>::to_vec));
        chunks.push(eocd.to_vec());
        routes.insert(path.to_owned(), route(chunks));
    }
    for (path, mut body) in tar_cases {
        body.resize(body.len() + 1024, 0);
        let chunks = body.chunks(256).map(<[u8]>::to_vec).collect();
        routes.insert(path.to_owned(), route(chunks));
    }

    let tar_html = tar_member(b"feed.txt", b'0', b"<?xml version=\"1.0\"?><error/>");
    for (path, chunks) in [
        ("/tar-gzip-xml", build_sync_flushed_gzip(&tar_html, 12)),
        ("/tar-bzip2-entries", {
            let mut encoder = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
            encoder.write_all(&many).expect("compress TAR");
            let compressed = encoder.finish().expect("finish compressed TAR");
            vec![compressed, vec![0; 1024]]
        }),
    ] {
        routes.insert(path.to_owned(), route(chunks));
    }
}

fn delayed_markup_routes() -> [(&'static str, StreamRoute); 5] {
    let prefix = b"# upstream feed comment\r\n".repeat(360);
    let tail = b"tail.example.test\n".repeat(320);
    let html = [prefix.as_slice(), b"  <html>", &tail].concat();
    let xml = [prefix.as_slice(), b"  <?xml ", &tail].concat();
    let challenge = [
        prefix.as_slice(),
        b"Attention Required! | Cloudflare",
        &tail,
    ]
    .concat();
    let mut encoder = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    encoder
        .write_all(&challenge)
        .expect("encode delayed challenge");
    let bzip2 = encoder.finish().expect("bzip2 stream");
    let mut tar = tar_member(b"feed.txt", b'0', &xml);
    tar.resize(tar.len() + 1024, 0);
    [
        (
            "/plain-late-html",
            html.chunks(1024).map(<[u8]>::to_vec).collect(),
        ),
        ("/gzip-late-html", build_sync_flushed_gzip(&html, 8)),
        (
            "/bzip2-late-challenge",
            vec![bzip2, vec![0; 1024], vec![0; 1024]],
        ),
        (
            "/zip-late-xml",
            zip_payload(zip::CompressionMethod::Stored, &xml)
                .chunks(1024)
                .map(<[u8]>::to_vec)
                .collect(),
        ),
        (
            "/tar-late-xml",
            tar.chunks(1024).map(<[u8]>::to_vec).collect(),
        ),
    ]
    .map(|(path, chunks)| {
        (
            path,
            StreamRoute {
                content_type: "application/octet-stream",
                declared_content_length: None,
                header_wait_ms: 0,
                chunks,
            },
        )
    })
}

fn build_hostile_routes() -> HashMap<String, StreamRoute> {
    let mut routes = HashMap::new();
    routes.insert(
        "/seed".to_owned(),
        StreamRoute {
            content_type: "text/plain",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: vec![b"lkg-safe.example.com\n".to_vec()],
        },
    );
    routes.insert(
        "/bad-ct".to_owned(),
        StreamRoute {
            content_type: "image/png",
            declared_content_length: None,
            header_wait_ms: 80,
            chunks: vec![vec![b'P'; 2048]; 16],
        },
    );
    routes.insert(
        "/bad-html-ct".to_owned(),
        StreamRoute {
            content_type: "Text/HTML; charset=UTF-8",
            declared_content_length: None,
            header_wait_ms: 80,
            chunks: vec![b"parseable.example.test\n".repeat(128); 16],
        },
    );
    routes.insert(
        "/bad-cl".to_owned(),
        StreamRoute {
            content_type: "text/plain",
            declared_content_length: Some(999_999),
            header_wait_ms: 80,
            chunks: vec![vec![b'L'; 2048]; 16],
        },
    );
    insert_bomb_and_gzip_routes(&mut routes);
    insert_archive_payload_routes(&mut routes);
    routes.extend(delayed_markup_routes().map(|(path, route)| (path.to_owned(), route)));

    let mut pdf_chunks = vec![b"%PDF-1.7\n1 0 obj\n(decoy.example.net)\n".to_vec()];
    pdf_chunks.extend(vec![vec![b'%'; 1024]; 20]);
    routes.insert(
        "/plain-pdf".to_owned(),
        StreamRoute {
            content_type: "text/plain",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: pdf_chunks,
        },
    );
    for (path, name, flags, method, uncomp) in [
        ("/zip-huge", "feed.txt", 0u16, 8u16, 500_000u32),
        ("/zip-slip", "../../etc/passwd", 0, 8, 64),
        ("/zip-enc", "feed.txt", 0x01, 8, 64),
        ("/zip-m99", "feed.txt", 0, 99, 64),
    ] {
        routes.insert(
            path.to_owned(),
            StreamRoute {
                content_type: "application/octet-stream",
                declared_content_length: None,
                header_wait_ms: 0,
                chunks: build_local_zip_chunks(name, flags, method, uncomp),
            },
        );
    }
    routes
}

async fn wait_for_stat(
    stats: &Mutex<HashMap<String, RouteStat>>,
    path: &str,
    min_requests: usize,
) -> RouteStat {
    for _ in 0..100 {
        if let Some(st) = stats.lock().expect("lock").get(path).cloned()
            && st.requests >= min_requests
        {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("timed out waiting for {min_requests} requests on {path}");
}

async fn peer_closed(stream: &TcpStream, wait: Duration) -> bool {
    let mut peek = [0u8; 1];
    matches!(
        tokio::time::timeout(wait, stream.peek(&mut peek)).await,
        Ok(Ok(0) | Err(_))
    )
}

async fn serve_stream_connection(
    mut stream: TcpStream,
    routes: Arc<HashMap<String, StreamRoute>>,
    stats: Arc<Mutex<HashMap<String, RouteStat>>>,
) {
    let _ = stream.set_nodelay(true);
    let mut req_buf = [0u8; 2048];
    let Ok(n) = stream.read(&mut req_buf).await else {
        return;
    };
    let req_line = String::from_utf8_lossy(&req_buf[..n]);
    let path = req_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();

    let Some(route) = routes.get(&path) else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let total_bytes: usize = route.chunks.iter().map(Vec::len).sum();
    let hdr = if let Some(cl) = route.declared_content_length {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n",
            route.content_type
        )
    } else {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            route.content_type
        )
    };
    if stream.write_all(hdr.as_bytes()).await.is_err() {
        return;
    }

    let mut sent = 0usize;
    let mut aborted = false;
    if route.header_wait_ms > 0
        && peer_closed(&stream, Duration::from_millis(route.header_wait_ms)).await
    {
        aborted = true;
    } else {
        for (idx, chunk) in route.chunks.iter().enumerate() {
            if idx > 0 && peer_closed(&stream, Duration::from_millis(20)).await {
                aborted = true;
                break;
            }
            let wire = if route.declared_content_length.is_some() {
                chunk.clone()
            } else {
                let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
                frame.extend_from_slice(chunk);
                frame.extend_from_slice(b"\r\n");
                frame
            };
            if stream.write_all(&wire).await.is_err() {
                aborted = true;
                break;
            }
            sent += chunk.len();
        }
        if !aborted && route.declared_content_length.is_none() {
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
    }

    let mut guard = stats.lock().expect("stats lock");
    let prev_reqs = guard.get(&path).map_or(0, |s| s.requests);
    guard.insert(
        path,
        RouteStat {
            requests: prev_reqs + 1,
            bytes_sent: sent,
            total_bytes,
            aborted_early: aborted || sent < total_bytes,
        },
    );
}

async fn verify_hostile_route_abort(
    harness: &StreamHarness,
    base: &str,
    sid: &str,
    eid: &str,
    stats: &Mutex<HashMap<String, RouteStat>>,
    case: (&str, StreamFlag, bool),
) {
    let (path, expected_flag, zero_bytes) = case;
    let url = format!("{base}{path}");
    let (_, tf) = harness
        .call(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "source_url": url })),
        )
        .await;
    assert!(
        tf["error"]
            .as_str()
            .is_some_and(|e| e.contains(expected_flag.tag())),
        "{path} test-fetch error: {:?}",
        tf["error"]
    );

    harness
        .call(
            Method::PUT,
            &format!("/api/sources/{sid}"),
            Some(json!({ "source_url": url })),
        )
        .await;
    let (_, s_ref) = harness
        .call(Method::POST, &format!("/api/sources/{sid}/refresh"), None)
        .await;
    assert_eq!(s_ref["status"], "DEGRADED");

    let (_, s_get) = harness
        .call(Method::GET, &format!("/api/sources/{sid}"), None)
        .await;
    assert!(
        s_get["last_error"]
            .as_str()
            .is_some_and(|e| e.contains(expected_flag.tag())),
        "{path} sources.last_error: {:?}",
        s_get["last_error"]
    );

    harness
        .call(
            Method::PUT,
            &format!("/api/exclusions/{eid}"),
            Some(json!({ "source_url": url })),
        )
        .await;
    let _ = harness
        .call(
            Method::POST,
            &format!("/api/exclusions/{eid}/refresh"),
            None,
        )
        .await;
    let (_, e_get) = harness
        .call(Method::GET, &format!("/api/exclusions/{eid}"), None)
        .await;
    assert!(
        e_get["last_error"]
            .as_str()
            .is_some_and(|e| e.contains(expected_flag.tag())),
        "{path} exclusions.last_error: {:?}",
        e_get["last_error"]
    );

    let stat = wait_for_stat(stats, path, 3).await;
    assert_eq!(stat.requests, 3, "{path} must not retry deterministic flag");
    assert!(
        stat.aborted_early,
        "{path} must abort stream early: {stat:?}"
    );
    assert!(stat.bytes_sent < stat.total_bytes, "{path}: {stat:?}");
    if zero_bytes {
        assert_eq!(stat.bytes_sent, 0, "{path} must read 0 body bytes");
    }
}

fn rejected_stream_cases() -> impl IntoIterator<Item = (&'static str, StreamFlag, bool)> {
    [
        ("/bad-ct", StreamFlag::UnwantedContentType, true),
        ("/bad-html-ct", StreamFlag::UnwantedContentType, true),
        ("/bad-cl", StreamFlag::ContentLengthTooLarge, true),
        ("/gz-bomb", StreamFlag::DecompressedTooLarge, false),
        ("/bz2-bomb", StreamFlag::DecompressedTooLarge, false),
        ("/gz-elf", StreamFlag::UnwantedBinary, false),
        ("/gz-nested-zip", StreamFlag::NestedArchive, false),
        ("/gz-html", StreamFlag::HtmlOrMarkup, false),
        ("/plain-late-html", StreamFlag::HtmlOrMarkup, false),
        ("/gzip-late-html", StreamFlag::HtmlOrMarkup, false),
        ("/bzip2-late-challenge", StreamFlag::HtmlOrMarkup, false),
        ("/zip-late-xml", StreamFlag::HtmlOrMarkup, false),
        ("/tar-late-xml", StreamFlag::HtmlOrMarkup, false),
        ("/plain-pdf", StreamFlag::UnwantedBinary, false),
        ("/zip-huge", StreamFlag::ZipBombSize, false),
        ("/zip-slip", StreamFlag::ZipPathTraversal, false),
        ("/zip-enc", StreamFlag::ZipEncrypted, false),
        ("/zip-m99", StreamFlag::ZipUnsupportedMethod, false),
        ("/zip-understated", StreamFlag::ZipBombSize, false),
        ("/zip-symlink", StreamFlag::ZipUnsupportedEntry, false),
        ("/zip-stored-nul", StreamFlag::UnwantedBinary, false),
        ("/zip-deflated-html", StreamFlag::HtmlOrMarkup, false),
        ("/tar-symlink", StreamFlag::TarUnsupportedEntry, false),
        ("/tar-hardlink", StreamFlag::TarUnsupportedEntry, false),
        ("/tar-device", StreamFlag::TarUnsupportedEntry, false),
        ("/tar-path", StreamFlag::ZipPathTraversal, false),
        ("/tar-nul", StreamFlag::UnwantedBinary, false),
        (
            "/tar-understated",
            StreamFlag::CorruptOrTruncatedArchive,
            false,
        ),
        ("/tar-gzip-xml", StreamFlag::HtmlOrMarkup, false),
        (
            "/tar-bzip2-entries",
            StreamFlag::DecompressedTooLarge,
            false,
        ),
    ]
}

#[tokio::test]
async fn aborts_hostile_streams_early_and_propagates_flags_across_all_surfaces() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let routes = Arc::new(build_hostile_routes());
    let stats: Arc<Mutex<HashMap<String, RouteStat>>> = Arc::default();

    let srv_routes = Arc::clone(&routes);
    let srv_stats = Arc::clone(&stats);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_stream_connection(
                stream,
                Arc::clone(&srv_routes),
                Arc::clone(&srv_stats),
            ));
        }
    });

    let harness = StreamHarness::new().await;
    let (_, grp) = harness
        .call(Method::POST, "/api/groups", Some(json!({ "name": "s3e" })))
        .await;
    let gid = grp["id"].as_str().expect("gid").to_owned();
    let (_, src) = harness
        .call(
            Method::POST,
            &format!("/api/groups/{gid}/sources"),
            Some(json!({
                "name": "s3e-src",
                "source_kind": "REMOTE_URL",
                "source_url": format!("{base}/seed")
            })),
        )
        .await;
    let sid = src["id"].as_str().expect("sid").to_owned();
    let (_, excl) = harness
        .call(
            Method::POST,
            "/api/exclusions",
            Some(json!({
                "name": "s3e-excl",
                "is_global": true,
                "source_url": format!("{base}/seed")
            })),
        )
        .await;
    let eid = excl["id"].as_str().expect("eid").to_owned();

    for refresh in [
        format!("/api/sources/{sid}/refresh"),
        format!("/api/exclusions/{eid}/refresh"),
    ] {
        let (_, synced) = harness.call(Method::POST, &refresh, None).await;
        assert_eq!(synced["status"], "SUCCESS");
    }

    for case in rejected_stream_cases() {
        verify_hostile_route_abort(&harness, &base, &sid, &eid, &stats, case).await;
    }

    let (_, logs) = harness
        .call(Method::GET, "/api/sync-logs?status=DEGRADED&limit=50", None)
        .await;
    assert!(
        logs.as_array()
            .expect("logs")
            .iter()
            .all(|row| row["error_message"]
                .as_str()
                .is_some_and(|m| m.contains("[FLAG:"))),
        "all degraded sync_logs must carry [FLAG:...]"
    );

    server.abort();
}

fn build_extra_stream_routes() -> HashMap<String, StreamRoute> {
    let mut routes = HashMap::new();
    routes.insert(
        "/plain-oversize".to_owned(),
        StreamRoute {
            content_type: "text/plain",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: vec![b"oversize.example.com\n".repeat(120); 24],
        },
    );

    let mut many_cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut many_cursor);
        let opts: zip::write::FileOptions<'_, '_, ()> =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for idx in 0..70 {
            zw.start_file(format!("m{idx}.txt"), opts).expect("entry");
            zw.write_all(&vec![b'a'; 256]).expect("write");
        }
        zw.finish().expect("finish");
    }
    routes.insert(
        "/zip-many".to_owned(),
        StreamRoute {
            content_type: "application/octet-stream",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: many_cursor
                .into_inner()
                .chunks(1024)
                .map(<[u8]>::to_vec)
                .collect(),
        },
    );

    let mut empty_cursor = std::io::Cursor::new(Vec::new());
    zip::ZipWriter::new(&mut empty_cursor)
        .finish()
        .expect("empty zip");
    routes.insert(
        "/zip-empty".to_owned(),
        StreamRoute {
            content_type: "application/zip",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: vec![empty_cursor.into_inner()],
        },
    );

    let mut g1 = flate2::write::GzEncoder::new(Vec::new(), Compression::fast());
    g1.write_all(br#"[{"domain":"pigz1.example.com"},"#)
        .expect("g1");
    let mut g2 = flate2::write::GzEncoder::new(Vec::new(), Compression::fast());
    g2.write_all(br#"{"domain":"pigz2.example.org"}]"#)
        .expect("g2");
    routes.insert(
        "/pigz-json".to_owned(),
        StreamRoute {
            content_type: "application/gzip",
            declared_content_length: None,
            header_wait_ms: 0,
            chunks: vec![g1.finish().expect("f1"), g2.finish().expect("f2")],
        },
    );
    routes
}

#[tokio::test]
async fn streams_remaining_flags_and_pigz_split_json_archives_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let routes = Arc::new(build_extra_stream_routes());
    let stats: Arc<Mutex<HashMap<String, RouteStat>>> = Arc::default();
    let r_clone = Arc::clone(&routes);
    let s_clone = Arc::clone(&stats);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_stream_connection(
                stream,
                Arc::clone(&r_clone),
                Arc::clone(&s_clone),
            ));
        }
    });

    let harness = StreamHarness::new().await;
    for (path, flag, early) in [
        ("/plain-oversize", StreamFlag::StreamTooLarge, true),
        ("/zip-many", StreamFlag::ZipTooManyEntries, true),
        ("/zip-empty", StreamFlag::EmptyArchive, false),
    ] {
        let (_, tf) = harness
            .call(
                Method::POST,
                "/api/sources/test-fetch",
                Some(json!({ "source_url": format!("{base}{path}") })),
            )
            .await;
        assert!(
            tf["error"].as_str().is_some_and(|e| e.contains(flag.tag())),
            "{path}: {:?}",
            tf["error"]
        );
        if early {
            let st = wait_for_stat(&stats, path, 1).await;
            assert!(st.aborted_early, "{path} expected early abort: {st:?}");
        }
    }

    let (_, ok_tf) = harness
        .call(
            Method::POST,
            "/api/sources/test-fetch",
            Some(json!({ "source_url": format!("{base}/pigz-json") })),
        )
        .await;
    assert_eq!(ok_tf["exact_domains_count"], 2);
    assert!(ok_tf["error"].is_null());

    server.abort();
}

#[test]
fn streaming_rejects_invalid_text_before_eof_in_plain_gzip_and_bzip2()
-> Result<(), Box<dyn std::error::Error>> {
    use flate2::write::GzEncoder;
    use simply_dns_list::stream_analyzer::StreamAnalyzer;

    let utf16 = [0xff, 0xfe, b'a', 0, 0x00, 0xd8, b'b', 0];
    let utf32 = [0, 0, 0xfe, 0xff, 0, 0, 0, b'a', 0, 0x11, 0, 0];
    let wide_nul = [0xfe, 0xff, 0, b'a', 0, 0];
    let cases: &[(&[u8], StreamFlag)] = &[
        (&utf16, StreamFlag::UnwantedBinary),
        (&utf32, StreamFlag::UnwantedBinary),
        (&wide_nul, StreamFlag::UnwantedBinary),
        (
            b"good.example.test\nbad\0text\n",
            StreamFlag::UnwantedBinary,
        ),
        (
            b"<custom-root>\nblocked.example.test\n</custom-root>\n",
            StreamFlag::HtmlOrMarkup,
        ),
        (
            b"<?xml version=\"1.0\"?><other />",
            StreamFlag::HtmlOrMarkup,
        ),
    ];
    let controls = [0x01, 0x08, 0x0b, 0x0c, 0x0e, 0x1f, 0x7f];
    let binary_comments = controls.map(|control| {
        [
            b"good.example.test\n# comment ".as_slice(),
            &[control],
            b" stays binary\n",
        ]
        .concat()
    });
    let cases = cases.iter().copied().chain(
        binary_comments
            .iter()
            .map(|bytes| (bytes.as_slice(), StreamFlag::UnwantedBinary)),
    );
    for (raw, flag) in cases {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(raw)?;
        let mut bzip2 = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bzip2.write_all(raw)?;
        for wire in [raw.to_vec(), gzip.finish()?, bzip2.finish()?] {
            let mut analyzer = StreamAnalyzer::new(36_864);
            let rejected = wire
                .chunks(1)
                .find_map(|chunk| analyzer.feed_chunk(chunk).err());
            assert_eq!(rejected.and_then(|err| err.flag()), Some(flag));
        }
    }

    let mut valid = StreamAnalyzer::new(1024);
    for byte in [0xff, 0xfe, b'a', 0, 0x3d, 0xd8, 0x03, 0xde] {
        valid.feed_chunk(&[byte])?;
    }
    assert!(valid.finish().is_ok());
    Ok(())
}

#[test]
fn streaming_checks_zip_crc_when_member_or_directory_record_arrives() {
    use simply_dns_list::stream_analyzer::StreamAnalyzer;
    use zip::CompressionMethod::{Deflated, Stored};
    for method in [Stored, Deflated] {
        let valid = zip_payload(method, b"rule.example.test\n");
        let directory = valid
            .windows(4)
            .position(|window| window == b"PK\x01\x02")
            .expect("central directory");
        let mut local_crc = valid.clone();
        local_crc[14] ^= 0xff;
        let mut analyzer = StreamAnalyzer::new(1024);
        analyzer
            .feed_chunk(&local_crc[..directory - 1])
            .expect("partial member");
        assert_eq!(
            analyzer
                .feed_chunk(&local_crc[directory - 1..directory])
                .expect_err("local CRC")
                .flag(),
            Some(StreamFlag::CorruptOrTruncatedArchive)
        );

        let mut central_crc = valid;
        central_crc[directory + 16] ^= 0xff;
        let mut analyzer = StreamAnalyzer::new(1024);
        analyzer
            .feed_chunk(&central_crc[..directory])
            .expect("valid member");
        assert_eq!(
            analyzer
                .feed_chunk(&central_crc[directory..central_crc.len() - 22])
                .expect_err("central CRC")
                .flag(),
            Some(StreamFlag::CorruptOrTruncatedArchive)
        );
    }
}

#[test]
fn scans_markup_across_chunk_boundaries_beyond_old_archive_prefix_limits() {
    use simply_dns_list::stream_analyzer::StreamAnalyzer;
    let prefix = b"# feed text comment\n".repeat(16_000);
    let tail = b"still.example.test\n".repeat(1000);
    for marker in [
        b"\t<custom-root>".as_slice(),
        b"<?xml version=\"1.0\"?>",
        b"\tAttention Required! | Cloudflare",
        b"long line before cf-browser-verificf-browser-verification",
    ] {
        let payload = [prefix.as_slice(), marker, b"\n", &tail].concat();
        let mut tar = tar_member(b"feed.txt", b'0', &payload);
        tar.resize(tar.len() + 1024, 0);
        for wire in [
            payload.clone(),
            zip_payload(zip::CompressionMethod::Stored, &payload),
            tar,
        ] {
            let mut analyzer = StreamAnalyzer::new(512 * 1024);
            let rejected = wire
                .chunks(101)
                .enumerate()
                .find_map(|(i, chunk)| analyzer.feed_chunk(chunk).err().map(|error| (i, error)));
            let (chunk, error) = rejected.expect("rejected during decoded streaming");
            assert_eq!(error.flag(), Some(StreamFlag::HtmlOrMarkup));
            assert!(
                (chunk + 1) * 101 < wire.len(),
                "wire tail must remain unread"
            );
        }
    }

    let wide = [
        "# preceding comment\n".repeat(350),
        "\u{2003}<html>".to_owned(),
    ]
    .concat();
    let mut analyzer = StreamAnalyzer::new(32_768);
    analyzer.feed_chunk(&[0xff, 0xfe]).expect("UTF-16 BOM");
    let flag = wide
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .find_map(|byte| {
            analyzer
                .feed_chunk(&[byte])
                .err()
                .and_then(|error| error.flag())
        });
    assert_eq!(flag, Some(StreamFlag::HtmlOrMarkup));
}

#[test]
fn rejects_multiline_markup_across_stream_chunks() {
    use simply_dns_list::stream_analyzer::StreamAnalyzer;

    for (tag, rest) in [
        ("<html", "\nlang=\"en\">"),
        ("<!doctype", "\nhtml>"),
        ("<xml", "\r\nversion=\"1.0\">"),
        ("<?xml", "\nversion=\"1.0\"?>"),
        ("<script", "\ndata-flag=\"value\">"),
        ("<svg", "\r\nwidth=\"1\">"),
    ] {
        let mut analyzer = StreamAnalyzer::new(1024);
        analyzer
            .feed_chunk(b"good.example.test\r\n")
            .expect("feed prefix");
        let error = tag
            .bytes()
            .chain(rest.bytes())
            .find_map(|byte| analyzer.feed_chunk(&[byte]).err())
            .expect("reject opening tag before EOF");
        assert_eq!(error.flag(), Some(StreamFlag::HtmlOrMarkup), "{tag}{rest}");
    }
}

#[test]
fn zip_rejects_inconsistent_eocd_during_streaming() {
    use simply_dns_list::stream_analyzer::StreamAnalyzer;

    let valid = zip_payload(zip::CompressionMethod::Stored, b"entry.example.test\n");
    let footer_start = valid.len() - 22;
    for (field, value) in [
        (4, 1u16.to_le_bytes().to_vec()),  // Split archive.
        (8, 0u16.to_le_bytes().to_vec()),  // Count on this disk.
        (10, 2u16.to_le_bytes().to_vec()), // Total count.
        (12, 0u32.to_le_bytes().to_vec()), // Directory size.
        (16, 0u32.to_le_bytes().to_vec()), // Directory offset.
    ] {
        let mut invalid = valid.clone();
        invalid[footer_start + field..footer_start + field + value.len()].copy_from_slice(&value);
        let mut analyzer = StreamAnalyzer::new(1024);
        analyzer
            .feed_chunk(&invalid[..invalid.len() - 1])
            .expect("incomplete footer");
        let error = analyzer
            .feed_chunk(&invalid[invalid.len() - 1..])
            .expect_err("invalid footer must abort without EOF");
        assert_eq!(error.flag(), Some(StreamFlag::CorruptOrTruncatedArchive));
    }

    let comment = b"fixture comment";
    let mut commented = valid;
    commented[footer_start + 20..]
        .copy_from_slice(&u16::try_from(comment.len()).expect("length").to_le_bytes());
    commented.extend_from_slice(comment);
    let mut analyzer = StreamAnalyzer::new(1024);
    for chunk in commented.chunks(1) {
        analyzer
            .feed_chunk(chunk)
            .expect("valid split footer and comment");
    }
    assert!(analyzer.finish().is_ok());

    let mut analyzer = StreamAnalyzer::new(1024);
    analyzer.feed_chunk(&commented).expect("valid footer");
    let error = analyzer
        .feed_chunk(b"trailing data")
        .expect_err("trailing data");
    assert_eq!(error.flag(), Some(StreamFlag::CorruptOrTruncatedArchive));
}

#[test]
fn validates_zip64_eocd_before_the_legacy_footer() -> Result<(), Box<dyn std::error::Error>> {
    use simply_dns_list::stream_analyzer::StreamAnalyzer;

    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer.set_raw_zip64_extensible_data_sector(Box::new([]));
    writer.start_file("entry.txt", zip::write::SimpleFileOptions::default())?;
    writer.write_all(b"entry.example.test\n")?;
    let valid = writer.finish()?.into_inner();
    let footer = valid.len() - 22 - 20 - 56;
    assert_eq!(&valid[footer..footer + 4], b"PK\x06\x06");
    let mut analyzer = StreamAnalyzer::new(1024);
    for chunk in valid.chunks(1) {
        analyzer.feed_chunk(chunk)?;
    }
    assert!(analyzer.finish().is_ok());

    let mut invalid = valid;
    invalid[footer + 32..footer + 40].copy_from_slice(&2u64.to_le_bytes());
    let mut analyzer = StreamAnalyzer::new(1024);
    let end = footer + 56;
    analyzer.feed_chunk(&invalid[..end - 1])?;
    let error = analyzer
        .feed_chunk(&invalid[end - 1..end])
        .expect_err("reject the ZIP64 count without waiting for the legacy footer");
    assert_eq!(error.flag(), Some(StreamFlag::CorruptOrTruncatedArchive));
    Ok(())
}

#[test]
fn zip_rejects_central_sizes_before_eof_including_zip64() {
    use simply_dns_list::stream_analyzer::StreamAnalyzer;
    use zip::CompressionMethod::{Deflated, Stored};
    for method in [Stored, Deflated] {
        let valid = zip_payload(method, b"entry.example.test\n");
        let directory = valid
            .windows(4)
            .position(|bytes| bytes == b"PK\x01\x02")
            .expect("directory");
        let fixed_end = directory + 46;
        let mut cases = Vec::new();
        for (field, declared, flag) in [
            (20, 1u32, StreamFlag::CorruptOrTruncatedArchive),
            (24, 1, StreamFlag::ZipBombSize),
            (24, 512, StreamFlag::CorruptOrTruncatedArchive),
        ] {
            let mut bytes = valid[..fixed_end].to_vec();
            bytes[directory + field..directory + field + 4]
                .copy_from_slice(&declared.to_le_bytes());
            cases.push((bytes, flag));
        }

        let mut zip64 = valid[..valid.len() - 22].to_vec();
        zip64[directory + 24..directory + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        zip64[directory + 30..directory + 32].copy_from_slice(&12u16.to_le_bytes());
        zip64.extend_from_slice(&[1, 0, 8, 0]);
        zip64.extend_from_slice(&512u64.to_le_bytes());
        cases.push((zip64, StreamFlag::CorruptOrTruncatedArchive));

        for (bytes, flag) in cases {
            let mut analyzer = StreamAnalyzer::new(1024);
            analyzer
                .feed_chunk(&bytes[..bytes.len() - 1])
                .expect("partial directory record");
            assert_eq!(
                analyzer
                    .feed_chunk(&bytes[bytes.len() - 1..])
                    .expect_err("size mismatch before end of central directory")
                    .flag(),
                Some(flag)
            );
        }
    }
}
