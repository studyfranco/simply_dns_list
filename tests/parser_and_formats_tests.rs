//! Comprehensive unit and integration tests for all 12 parser modes (`AUTO` + 11 explicit modes),
//! decompression codecs (`.gz`, `.bz2`, `.zip`, TAR, bomb limits), IDNA punycode, HTML guards,
//! exclusion matching, subdomain deduplication, and all 11 output format renderers with round-trip
//! parsing.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::str::FromStr;
use std::sync::Arc;

use bzip2::write::BzEncoder;
use flate2::Compression;
use flate2::write::GzEncoder;
use uuid::Uuid;

use simply_dns_list::cache::{CompiledEndpoint, compile_domain_sets, is_domain_excluded};
use simply_dns_list::decompress::{DecompressError, decode_text_lossy, decompress_payload};
use simply_dns_list::domain::{extract_domain_from_url, normalize_domain};
use simply_dns_list::formats::{FeedVariant, OutputFormat, RenderMetadata, render_feed};
use simply_dns_list::parsers::{ParseError, ParserMode, parse_feed};
use simply_dns_list::stream_analyzer::StreamFlag;

#[test]
fn parses_utf8_bom_crlf_and_non_utf8_comment_bytes() {
    let mut raw_bytes = Vec::new();
    raw_bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    raw_bytes.extend_from_slice(b"# Third-party comment with Latin-1 bytes: ");
    raw_bytes.extend_from_slice(&[0xE9, 0xF1, 0xFF, 0xFE]);
    raw_bytes.extend_from_slice(b"\r\nads.example.com\r\n\xEF\xBB\xBFtracker.example.org\r\n");

    let decoded = decode_text_lossy(&raw_bytes);
    let parsed = parse_feed(&decoded, ParserMode::Domains, None).expect("parses lossy utf8");
    assert_eq!(parsed.detected_format, "DOMAINS");
    assert_eq!(parsed.exact_count, 2);
    assert_eq!(parsed.wildcard_count, 0);
    assert_eq!(parsed.skipped_count, 0);
    assert!(parsed.exact_domains.contains("ads.example.com"));
    assert!(parsed.exact_domains.contains("tracker.example.org"));
}

#[test]
fn exercises_hosts_wildcard_domains_and_urls_modes_with_reserved_noise_filtering() {
    let hosts_feed = concat!(
        "\u{feff}# Standard /etc/hosts header\r\n",
        "127.0.0.1 localhost localhost.localdomain local\r\n",
        "::1 localhost ip6-localhost ip6-loopback\r\n",
        "0.0.0.0 broadcasthost\r\n",
        "0.0.0.0 a.example.com b.example.com # trailing inline comment\r\n",
        "127.0.0.1 c.example.org 192.0.2.1 2001:db8::1 wpad router.localhost\r\n",
        ":: d.example.net\r\n",
        "192.0.2.50 non-sinkhole.example.test\r\n",
    );
    let parsed_hosts = parse_feed(hosts_feed, ParserMode::Hosts, None).expect("hosts mode");
    assert_eq!(parsed_hosts.detected_format, "HOSTS");
    assert_eq!(
        parsed_hosts.exact_domains,
        BTreeSet::from([
            "a.example.com".to_owned(),
            "b.example.com".to_owned(),
            "c.example.org".to_owned(),
            "d.example.net".to_owned(),
        ])
    );
    assert_eq!(parsed_hosts.wildcard_count, 0);
    assert_eq!(parsed_hosts.skipped_count, 2);

    let wildcard_feed =
        "*.wild1.example.com\r\n.wild2.example.org # comment\r\ninvalid..domain\r\n";
    let parsed_wild = parse_feed(wildcard_feed, ParserMode::Wildcard, None).expect("wildcard mode");
    assert_eq!(parsed_wild.detected_format, "WILDCARD");
    assert_eq!(
        parsed_wild.wildcard_domains,
        BTreeSet::from([
            "wild1.example.com".to_owned(),
            "wild2.example.org".to_owned()
        ])
    );
    assert_eq!(parsed_wild.skipped_count, 1);

    let urls_feed = concat!(
        "https://login.phish.example.com:8443/auth/verify?user=1\n",
        "hxxp://defanged.example.org/payload.bin\n",
        "hxxps://secure-defanged.example.net/dropper\n",
        "schemeless.example.test/malware.exe\n",
        "http://192.0.2.88/ip-literal.sh\n",
        "http://[2001:db8::1]:8080/v6.sh\n",
    );
    let parsed_urls = parse_feed(urls_feed, ParserMode::Urls, None).expect("urls mode");
    assert_eq!(parsed_urls.detected_format, "URLS");
    assert_eq!(
        parsed_urls.exact_domains,
        BTreeSet::from([
            "defanged.example.org".to_owned(),
            "login.phish.example.com".to_owned(),
            "schemeless.example.test".to_owned(),
            "secure-defanged.example.net".to_owned(),
        ])
    );
    assert_eq!(parsed_urls.skipped_count, 2);
}

#[test]
fn exercises_adblock_dnsmasq_rpz_and_unbound_modes() {
    let adblock_feed = concat!(
        "[Adblock Plus 2.0]\n",
        "! Title: Example Adblock Feed\n",
        "||ads.example.com^\n",
        "||sub.track.example.org^$important,third-party\n",
        "||slash.example.net/^\n",
        "@@||exception.example.com^\n",
        "example.com##.sponsor-banner\n",
        "example.org#@#.allowed-banner\n",
        "example.net#?#.abp-hide\n",
        "example.test#$#abort-on-property-read\n",
        "||badfilter.example.com^$badfilter\n",
        "||cdn.example.org/assets/app.js\n",
    );
    let parsed_abp = parse_feed(adblock_feed, ParserMode::Auto, None).expect("adblock auto");
    assert_eq!(parsed_abp.detected_format, "ADBLOCK");
    assert_eq!(
        parsed_abp.wildcard_domains,
        BTreeSet::from(["ads.example.com".to_owned(), "slash.example.net".to_owned(),])
    );
    assert_eq!(parsed_abp.exact_count, 0);

    let dnsmasq_feed = concat!(
        "local=/masq1.example.com/\n",
        "server=/masq2.example.org/\n",
        "address=/masq3.example.net/0.0.0.0\n",
        "address=/masq4.example.test/::1\n",
        "address=/masq5.example.com/# # sinkhole\n",
        "address=/masq6.example.org/127.0.0.1\n",
        "address=/masq7.example.net/::\n",
        "address=/masq8.example.test/\n",
        "server=/normal-forward.example.org/# # default upstream\n",
        "server=/loopback-forward.example.net/127.0.0.1\n",
        "server=/upstream-forward.example.com/192.0.2.53\n",
    );
    let parsed_masq = parse_feed(dnsmasq_feed, ParserMode::Dnsmasq, None).expect("dnsmasq mode");
    assert_eq!(parsed_masq.detected_format, "DNSMASQ");
    assert_eq!(
        parsed_masq.wildcard_domains.into_iter().collect::<Vec<_>>(),
        [
            "masq1.example.com",
            "masq2.example.org",
            "masq3.example.net",
            "masq4.example.test",
            "masq5.example.com",
            "masq6.example.org",
            "masq7.example.net",
            "masq8.example.test",
        ]
    );
    assert_eq!(parsed_masq.skipped_count, 3);

    let rpz_feed = concat!(
        "$TTL 3600\n",
        "@ SOA localhost. root.localhost. 2026112501 28800 3600 259200 3600\n",
        "  NS  localhost.\n",
        "exact-only.example.com CNAME .\n",
        "both.example.org CNAME .\n",
        "*.both.example.org CNAME .\n",
        "*.wild-only.example.net 300 IN CNAME .\n",
        "passthrough.example.test CNAME rpz-passthru.\n",
    );
    let parsed_rpz = parse_feed(rpz_feed, ParserMode::Rpz, None).expect("rpz mode");
    assert_eq!(parsed_rpz.detected_format, "RPZ");
    assert_eq!(
        parsed_rpz.exact_domains,
        BTreeSet::from([
            "both.example.org".to_owned(),
            "exact-only.example.com".to_owned()
        ])
    );
    assert_eq!(
        parsed_rpz.wildcard_domains,
        BTreeSet::from([
            "both.example.org".to_owned(),
            "wild-only.example.net".to_owned()
        ])
    );
    assert_eq!(parsed_rpz.skipped_count, 1);

    let unbound_feed = concat!(
        "local-zone: \"ub-nx.example.com.\" always_nxdomain\n",
        "local-zone: \"ub-refuse.example.org.\" always_refuse\n",
        "local-zone: \"ub-static.example.net.\" redirect\n",
        "local-data: \"ub-static.example.net. A 0.0.0.0\"\n",
        "local-zone: \"ub-allow.example.test.\" transparent\n",
    );
    let parsed_ub = parse_feed(unbound_feed, ParserMode::Auto, None).expect("unbound auto");
    assert_eq!(parsed_ub.detected_format, "UNBOUND");
    assert_eq!(
        parsed_ub.wildcard_domains,
        BTreeSet::from([
            "ub-nx.example.com".to_owned(),
            "ub-refuse.example.org".to_owned(),
            "ub-static.example.net".to_owned(),
        ])
    );
    assert_eq!(parsed_ub.skipped_count, 1);
}

#[test]
fn exercises_csv_json_and_controld_modes_with_detail_url_and_action_filtering() {
    let phishtank_csv = concat!(
        "phish_id,url,phish_detail_url,submission_time,verified,online,target\r\n",
        "101,\"https://login.phish.example.com/verify?a=1,b=2\",http://phishtank.example.org/phish_detail.php?phish_id=101,2026-11-25T00:00:00Z,yes,yes,Other\r\n",
        "102,http://*.wild-phish.example.net/index.html,http://phishtank.example.org/phish_detail.php?phish_id=102,2026-11-25T00:00:00Z,yes,yes,Other\r\n",
        "103,*.wild-col.example.test,http://phishtank.example.org/phish_detail.php?phish_id=103,2026-11-25T00:00:00Z,yes,yes,Other\r\n",
    );
    let parsed_csv = parse_feed(phishtank_csv, ParserMode::Csv, None).expect("csv mode");
    assert_eq!(parsed_csv.detected_format, "CSV");
    assert!(parsed_csv.exact_domains.contains("login.phish.example.com"));
    assert!(
        parsed_csv
            .wildcard_domains
            .contains("wild-col.example.test")
    );
    assert!(!parsed_csv.exact_domains.contains("phishtank.example.org"));

    let custom_csv = "col_a,threat_host\n1,custom-csv.example.org\n";
    let parsed_custom_csv = parse_feed(
        custom_csv,
        ParserMode::Csv,
        Some(r#"{"column":"threat_host"}"#),
    )
    .expect("custom csv column");
    assert!(
        parsed_custom_csv
            .exact_domains
            .contains("custom-csv.example.org")
    );

    let json_feed = r#"{
        "data": [
            {"domain": "json-exact.example.com", "reference": "https://ref.example.org/1"},
            {"domain": "*.json-wild.example.net"},
            {"domain": "||json-abp.example.test^"}
        ]
    }"#;
    let parsed_json = parse_feed(json_feed, ParserMode::Json, None).expect("json mode");
    assert_eq!(parsed_json.detected_format, "JSON");
    assert_eq!(
        parsed_json.exact_domains,
        BTreeSet::from(["json-exact.example.com".to_owned()])
    );
    assert_eq!(
        parsed_json.wildcard_domains,
        BTreeSet::from([
            "json-abp.example.test".to_owned(),
            "json-wild.example.net".to_owned(),
        ])
    );

    let ndjson_payload = concat!(
        r#"{"nested":{"indicator":"jsonl1.example.com"}}"#,
        "\n",
        r#"{"nested":{"indicator":"*.jsonl2.example.org"}}"#,
        "\n"
    );
    let parsed_jsonl = parse_feed(
        ndjson_payload,
        ParserMode::Json,
        Some(r#"{"field":"nested.indicator"}"#),
    )
    .expect("jsonl custom field");
    assert_eq!(parsed_jsonl.exact_count, 1);
    assert_eq!(parsed_jsonl.wildcard_count, 1);

    let controld_active = r#"{
        "group": { "group": "Threat Folder", "action": { "do": 0, "status": 1 } },
        "rules": [
            { "PK": "block1.example.com", "action": { "do": 0, "status": 1 } },
            { "PK": "*.block2.example.org", "action": { "do": 0, "status": 1 } },
            { "PK": "inherited-block.example.net" },
            { "PK": "bypass.example.com", "action": { "do": 1, "status": 1 } },
            { "PK": "spoof.example.org", "action": { "do": 2, "status": 1 } },
            { "PK": "redirect.example.net", "action": { "do": 3, "status": 1 } },
            { "PK": "disabled-rule.example.test", "action": { "do": 0, "status": 0 } }
        ]
    }"#;
    let parsed_cd =
        parse_feed(controld_active, ParserMode::ControlD, None).expect("controld active");
    assert_eq!(parsed_cd.detected_format, "CONTROLD");
    assert_eq!(parsed_cd.exact_count, 0);
    assert_eq!(
        parsed_cd.wildcard_domains,
        BTreeSet::from([
            "block1.example.com".to_owned(),
            "block2.example.org".to_owned(),
        ])
    );
    assert_eq!(parsed_cd.skipped_count, 5);

    let controld_disabled_group = r#"{
        "group": { "group": "Disabled Folder", "action": { "do": 0, "status": 0 } },
        "rules": [
            { "PK": "block1.example.com", "action": { "do": 0, "status": 1 } }
        ]
    }"#;
    let parsed_disabled =
        parse_feed(controld_disabled_group, ParserMode::Auto, None).expect("controld disabled");
    assert_eq!(parsed_disabled.detected_format, "CONTROLD");
    assert_eq!(parsed_disabled.total_count(), 0);
    assert_eq!(parsed_disabled.skipped_count, 1);
}

#[test]
fn enforces_html_guard_vs_pre_wrapper_and_idna_punycode() {
    let pre_wrapped =
        "<pre>\nhttps://pre-host.example.com/malware.bin\nb\u{fc}cher.example.org\n</pre>\n";
    let parsed_pre = parse_feed(pre_wrapped, ParserMode::Auto, None).expect("pre wrapper allowed");
    assert!(parsed_pre.exact_domains.contains("pre-host.example.com"));
    assert!(
        parsed_pre
            .exact_domains
            .contains("xn--bcher-kva.example.org")
    );

    for html_page in [
        "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>",
        "<html><head><title>403 Forbidden</title></head><body> Denied </body></html>",
        "<div class=\"cf-browser-verification\">Attention Required! | Cloudflare</div>",
        "<?xml version=\"1.0\"?><rss><channel></channel></rss>",
    ] {
        assert_eq!(
            parse_feed(html_page, ParserMode::Auto, None),
            Err(ParseError::HtmlResponseDetected)
        );
    }

    assert_eq!(
        normalize_domain("M\u{fc}nchen.Example.Test."),
        Some("xn--mnchen-3ya.example.test".to_owned())
    );
    assert_eq!(
        normalize_domain("xn--bcher-kva.example.com:443"),
        Some("xn--bcher-kva.example.com".to_owned())
    );
    assert_eq!(
        extract_domain_from_url("https://bücher.example.net:8443/path"),
        Some("xn--bcher-kva.example.net".to_owned())
    );
}

#[test]
fn decompresses_gz_bz2_zip_and_rejects_decompression_bombs() {
    let raw_feed = b"||gz-bz-zip.example.com^\n||second.example.org^\n";
    let ceiling = 128u64;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(raw_feed).expect("gz write");
    let gz_bytes = gz.finish().expect("gz finish");
    let unpacked_gzip = decompress_payload(&gz_bytes, ceiling).expect("gz under ceiling");
    assert_eq!(unpacked_gzip, raw_feed);
    assert_eq!(
        decompress_payload(&gz_bytes, 16),
        Err(DecompressError::TooLarge {
            flag: StreamFlag::DecompressedTooLarge,
            limit_bytes: 16,
        })
    );

    let mut bz = BzEncoder::new(Vec::new(), bzip2::Compression::default());
    bz.write_all(raw_feed).expect("bz write");
    let bz_bytes = bz.finish().expect("bz finish");
    let unpacked_bzip2 = decompress_payload(&bz_bytes, ceiling).expect("bz under ceiling");
    assert_eq!(unpacked_bzip2, raw_feed);
    assert_eq!(
        decompress_payload(&bz_bytes, 16),
        Err(DecompressError::TooLarge {
            flag: StreamFlag::DecompressedTooLarge,
            limit_bytes: 16,
        })
    );

    let mut zip_cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_cursor);
        let opts: zip::write::FileOptions<'_, '_, ()> =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("part1.txt", opts).expect("start part1");
        zw.write_all(b"zip1.example.com").expect("write part1");
        zw.start_file("part2.txt", opts).expect("start part2");
        zw.write_all(b"zip2.example.org").expect("write part2");
        zw.finish().expect("finish zip");
    }
    let zip_bytes = zip_cursor.into_inner();
    let unpacked_archive = decompress_payload(&zip_bytes, ceiling).expect("zip under ceiling");
    let parsed_zip = parse_feed(
        &decode_text_lossy(&unpacked_archive),
        ParserMode::Auto,
        None,
    )
    .expect("parse zip");
    assert_eq!(parsed_zip.exact_count, 2);
    assert_eq!(
        decompress_payload(&zip_bytes, 10),
        Err(DecompressError::TooLarge {
            flag: StreamFlag::ZipBombSize,
            limit_bytes: 10,
        })
    );
}

#[test]
fn all_eight_output_formats_round_trip_through_auto_parser() {
    let domains = vec![
        "alpha.example.com".to_owned(),
        "beta.example.org".to_owned(),
        "gamma.example.net".to_owned(),
    ];
    let expected_set: BTreeSet<String> = domains.iter().cloned().collect();

    for include_comments in [true, false] {
        let meta = RenderMetadata {
            endpoint_id: Uuid::nil(),
            endpoint_name: "roundtrip-suite",
            include_header_comments: include_comments,
            serial: 202_611_251,
            generated_iso: "2026-11-25T12:00:00Z",
        };

        for (fmt, expected_detected, is_wildcard_parsed) in [
            (OutputFormat::OnlyDomains, "DOMAINS", false),
            (OutputFormat::Wildcard, "WILDCARD", true),
            (OutputFormat::Adblock, "ADBLOCK", true),
            (OutputFormat::Dnsmasq, "DNSMASQ", true),
            (OutputFormat::Rpz, "RPZ", true),
            (OutputFormat::Hosts, "HOSTS", false),
            (OutputFormat::Unbound, "UNBOUND", true),
            (OutputFormat::ControlD, "CONTROLD", true),
            (OutputFormat::Squid, "DOMAINS", false),
            (OutputFormat::SquidDot, "WILDCARD", true),
        ] {
            let rendered = render_feed(&domains, &[], fmt, &meta).expect("render feed");
            assert_eq!(rendered.domain_count, 3);
            assert!(rendered.etag.starts_with('"') && rendered.etag.ends_with('"'));
            if matches!(fmt, OutputFormat::Squid | OutputFormat::SquidDot) {
                assert!(!rendered.body_str().contains('#'));
            }

            let reparsed = parse_feed(rendered.body_str(), ParserMode::Auto, None)
                .unwrap_or_else(|e| panic!("roundtrip failed for {fmt:?}: {e}"));
            assert_eq!(reparsed.detected_format, expected_detected);
            assert_eq!(reparsed.skipped_count, 0);
            if is_wildcard_parsed {
                assert_eq!(reparsed.wildcard_domains, expected_set);
                assert_eq!(
                    reparsed.exact_count,
                    if fmt == OutputFormat::Rpz { 3 } else { 0 }
                );
            } else {
                assert_eq!(reparsed.exact_domains, expected_set);
                assert_eq!(reparsed.wildcard_count, 0);
            }
        }

        let sg = render_feed(&domains, &[], OutputFormat::SquidGuard, &meta).expect("squidguard");
        assert_eq!(sg.domain_count, 3);
        assert!(!sg.body_str().contains('#'));
        let unpacked = decompress_payload(sg.as_bytes(), 16_384).expect("gunzip squidguard tar");
        let reparsed_sg =
            parse_feed(&decode_text_lossy(&unpacked), ParserMode::Auto, None).expect("parse sg");
        assert_eq!(reparsed_sg.exact_domains, expected_set);
        assert_eq!(reparsed_sg.wildcard_count, 0);
    }

    assert_eq!(
        OutputFormat::from_str("domains").expect("domains alias"),
        OutputFormat::OnlyDomains
    );
    assert_eq!(
        OutputFormat::from_str("onlydomains").expect("onlydomains"),
        OutputFormat::OnlyDomains
    );
}

#[test]
fn verifies_recursive_vs_plain_subdomain_deduplication_and_exclusions() -> std::io::Result<()> {
    let candidate_exact = BTreeSet::from([
        "parent.example.com".to_owned(),
        "sub.parent.example.com".to_owned(),
        "deep.sub.parent.example.com".to_owned(),
        "child.wildparent.example.org".to_owned(),
        "exact-allowed.example.net".to_owned(),
        "keep.exact-allowed.example.net".to_owned(),
        "sub.tree-allowed.example.test".to_owned(),
    ]);
    let candidate_wildcard = BTreeSet::from([
        "wildparent.example.org".to_owned(),
        "tree-allowed.example.test".to_owned(),
    ]);
    let exact_exclusions = HashSet::from(["exact-allowed.example.net".to_owned()]);
    let subdomain_exclusions = HashSet::from(["tree-allowed.example.test".to_owned()]);

    assert!(is_domain_excluded(
        "exact-allowed.example.net",
        &exact_exclusions,
        &subdomain_exclusions
    ));
    assert!(!is_domain_excluded(
        "keep.exact-allowed.example.net",
        &exact_exclusions,
        &subdomain_exclusions
    ));
    assert!(is_domain_excluded(
        "sub.tree-allowed.example.test",
        &exact_exclusions,
        &subdomain_exclusions
    ));

    let sets = compile_domain_sets(
        &candidate_exact,
        &candidate_wildcard,
        &exact_exclusions,
        &subdomain_exclusions,
    );
    assert_eq!(sets.excluded_count, 3);
    assert_eq!(
        sets.plain_domains,
        vec![
            "child.wildparent.example.org".to_owned(),
            "deep.sub.parent.example.com".to_owned(),
            "keep.exact-allowed.example.net".to_owned(),
            "parent.example.com".to_owned(),
            "sub.parent.example.com".to_owned(),
            "wildparent.example.org".to_owned(),
        ]
    );
    assert_eq!(
        sets.recursive_domains,
        vec![
            "keep.exact-allowed.example.net".to_owned(),
            "parent.example.com".to_owned(),
            "wildparent.example.org".to_owned(),
        ]
    );

    let mut ep_plain = CompiledEndpoint {
        endpoint_id: Uuid::new_v4(),
        name: "plain-ep".to_owned(),
        dedupe_subdomains_on_plain: false,
        include_header_comments: false,
        plain_domains: Arc::new(sets.plain_domains.clone()),
        recursive_domains: Arc::new(sets.recursive_domains.clone()),
        allow_exceptions: sets.allow_exceptions,
        excluded_count: sets.excluded_count,
        omitted_count: sets.omitted_count,
        serial: 1,
        generated_iso: "2026-11-25T00:00:00Z".to_owned(),
        revision: 1,
        last_modified: time::OffsetDateTime::UNIX_EPOCH,
        rendered: HashMap::new(),
    };
    assert_eq!(ep_plain.render(OutputFormat::OnlyDomains)?.domain_count, 6);
    assert_eq!(ep_plain.render(OutputFormat::Hosts)?.domain_count, 6);
    for recursive_fmt in [
        OutputFormat::Wildcard,
        OutputFormat::Adblock,
        OutputFormat::Dnsmasq,
        OutputFormat::Rpz,
        OutputFormat::Unbound,
        OutputFormat::ControlD,
    ] {
        assert_eq!(ep_plain.render(recursive_fmt)?.domain_count, 3);
    }

    let mut ep_deduped = CompiledEndpoint {
        dedupe_subdomains_on_plain: true,
        rendered: HashMap::new(),
        ..ep_plain
    };
    assert_eq!(
        ep_deduped.render(OutputFormat::OnlyDomains)?.domain_count,
        3
    );
    assert_eq!(ep_deduped.render(OutputFormat::Hosts)?.domain_count, 6);
    Ok(())
}

#[test]
fn parses_jsonl_arrays_and_objects_as_complete_records() {
    let jsonl = concat!(
        "# JSONL feed\n",
        "[42]\n",
        "[{\"domain\":\"one.example.com\"}, \"*.two.example.org\"]\n",
        "# comment\n\n",
        "{\"domain\":\"three.example.net\"}\n",
        "// comment\n",
        "[\"four.example.test\"]\n",
    );
    for mode in [ParserMode::Auto, ParserMode::Json] {
        let parsed = parse_feed(jsonl, mode, None).expect("valid JSONL");
        assert_eq!(
            parsed.exact_domains.into_iter().collect::<Vec<_>>(),
            ["four.example.test", "one.example.com", "three.example.net"]
        );
        assert_eq!(
            parsed.wildcard_domains.into_iter().collect::<Vec<_>>(),
            ["two.example.org"]
        );
        assert_eq!(parsed.skipped_count, 0);
    }
}

#[test]
fn rejects_truncated_structured_feeds_while_keeping_adblock_header() {
    let header_only =
        parse_feed("[Adblock Plus]", ParserMode::Auto, None).expect("empty Adblock list");
    assert_eq!(header_only.detected_format, "ADBLOCK");
    assert_eq!(header_only.total_count(), 0);

    let adblock_with_bracket = "[Adblock Plus]\n||abp-still-works.example.com^\n";
    let parsed_abp =
        parse_feed(adblock_with_bracket, ParserMode::Auto, None).expect("adblock header");
    assert_eq!(parsed_abp.detected_format, "ADBLOCK");
    assert!(
        parsed_abp
            .wildcard_domains
            .contains("abp-still-works.example.com")
    );

    for header in ["[", "[   ", "[42", "[Adblock Plus]"] {
        assert!(!simply_dns_list::parsers::json_parser::looks_like_json_payload(header));
    }
    for truncated_json in [
        "[ \n [",
        "[ \n \"half-cut.example.test",
        "[\"good.example.test\"]\n[\"half-cut.example.test",
        "[\"good.example.test\"]\n42",
        "{\"domain\":\"a.example.com\"}\n # comment\nmalformed\n{\"domain\":\"b.example.org\"}",
        r#"[{"domain":"a.example.com""#,
        "[\n{\"domain\":\"a.example.com\"},\n{\"domain\":\"half-cut",
        "{\"domain\":\"a.example.com\"}\n{\"domain\":\"half-cut",
        r#"{"group":{"group":"G","action":{"do":0,"status":1}},"rules":[{"PK":"a.example.com"},{"PK":"half-cut"#,
    ] {
        assert!(
            matches!(
                parse_feed(truncated_json, ParserMode::Auto, None),
                Err(ParseError::MalformedPayload(_))
            ),
            "Auto must reject truncated JSON payload: {truncated_json}"
        );
        assert!(
            matches!(
                parse_feed(truncated_json, ParserMode::Json, None),
                Err(ParseError::MalformedPayload(_))
            ),
            "Json mode must reject truncated JSON payload: {truncated_json}"
        );
    }

    let truncated_controld = r#"{"group":{"group":"G","action":{"do":0,"status":1}},"rules":[{"PK":"a.example.com"},{"PK":"half-cut"#;
    assert!(matches!(
        parse_feed(truncated_controld, ParserMode::ControlD, None),
        Err(ParseError::MalformedPayload(_))
    ));

    let truncated_csv = concat!(
        "id,url,phish_detail_url\n",
        "1,https://ok.example.com/a,https://phishtank.example.org/1\n",
        "2,\"https://half-cut.example.net/login?x=1,y=2"
    );
    for mode in [ParserMode::Auto, ParserMode::Csv] {
        let multiline = "url,\"detail\nfield\"\r\nvalid.example.test,\"one \"\"quote\"\"\ntwo\"";
        let parsed = parse_feed(multiline, mode, None).expect("valid multiline CSV");
        assert_eq!(parsed.detected_format, "CSV");
        assert!(parsed.exact_domains.contains("valid.example.test"));
        assert!(matches!(
            parse_feed("url,\"unclosed\nhalf-cut.example.test", mode, None),
            Err(ParseError::MalformedPayload(_))
        ));
        assert!(matches!(
            parse_feed("url,id\n\"good.example.test\"bad,2", mode, None),
            Err(ParseError::MalformedPayload(_))
        ));
        assert!(
            matches!(
                parse_feed(truncated_csv, mode, None),
                Err(ParseError::MalformedPayload(_))
            ),
            "{mode:?} must reject CSV with unbalanced quotes"
        );
    }
}

#[test]
fn rejects_truncated_archives_and_missing_trailers() {
    let mut large_feed = Vec::new();
    for idx in 0..256 {
        large_feed.extend_from_slice(format!("host-{idx}.example.com\n").as_bytes());
    }

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&large_feed).expect("gz write");
    let gz_bytes = gz.finish().expect("gz finish");
    let gz_mid = &gz_bytes[..gz_bytes.len() * 55 / 100];
    let gz_no_trailer = &gz_bytes[..gz_bytes.len() - 4];
    assert!(matches!(
        decompress_payload(gz_mid, 1024 * 1024),
        Err(DecompressError::CorruptStream(_))
    ));
    assert!(matches!(
        decompress_payload(gz_no_trailer, 1024 * 1024),
        Err(DecompressError::CorruptStream(_))
    ));

    let mut bz = BzEncoder::new(Vec::new(), bzip2::Compression::default());
    bz.write_all(&large_feed).expect("bz write");
    let bz_bytes = bz.finish().expect("bz finish");
    let bz_mid = &bz_bytes[..bz_bytes.len() * 55 / 100];
    let bz_no_eos = &bz_bytes[..bz_bytes.len() - 6];
    assert!(matches!(
        decompress_payload(bz_mid, 1024 * 1024),
        Err(DecompressError::CorruptStream(_))
    ));
    assert!(matches!(
        decompress_payload(bz_no_eos, 1024 * 1024),
        Err(DecompressError::CorruptStream(_))
    ));

    let mut zip_cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_cursor);
        let opts: zip::write::FileOptions<'_, '_, ()> =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("feed.txt", opts).expect("start zip file");
        zw.write_all(&large_feed).expect("write zip file");
        zw.finish().expect("finish zip");
    }
    let zip_bytes = zip_cursor.into_inner();
    let zip_mid = &zip_bytes[..zip_bytes.len() * 55 / 100];
    assert!(matches!(
        decompress_payload(zip_mid, 1024 * 1024),
        Err(DecompressError::CorruptStream(_))
    ));
}

#[test]
fn plain_domain_feeds_honor_all_comment_styles_case_trailing_dot_and_idn() {
    let feed = concat!(
        "# hash comment\n",
        "! bang comment\n",
        "; semicolon comment\n",
        "\n",
        "   \n",
        "UPPER.Example.COM\n",
        "trailing.example.org.\n",
        "bücher.example.net\n",
        "inline.example.test # inline comment\n",
        "dup.example.com\n",
        "DUP.EXAMPLE.COM.\n",
    );
    for mode in [ParserMode::Domains, ParserMode::Auto] {
        let parsed = parse_feed(feed, mode, None).expect("plain domains");
        assert_eq!(parsed.detected_format, "DOMAINS", "{mode:?}");
        assert_eq!(
            parsed.exact_domains.into_iter().collect::<Vec<_>>(),
            [
                "dup.example.com",
                "inline.example.test",
                "trailing.example.org",
                "upper.example.com",
                "xn--bcher-kva.example.net",
            ],
            "{mode:?}"
        );
        assert_eq!(parsed.wildcard_count, 0);
        assert_eq!(parsed.skipped_count, 0);
    }
}

#[test]
fn unbound_modes_import_blocking_actions_and_skip_non_blocking_actions() {
    let feed = concat!(
        "local-zone: \"nx.example.com.\" always_nxdomain\n",
        "local-zone: \"refuse.example.org.\" always_refuse\n",
        "local-zone: \"static.example.net.\" static\n",
        "local-zone: \"redirect.example.test.\" redirect\n",
        "local-zone: \"transparent.example.com.\" transparent\n",
        "local-zone: \"inform.example.org.\" inform\n",
        "local-zone: \"typetransparent.example.net.\" typetransparent\n",
    );
    for mode in [ParserMode::Unbound, ParserMode::Auto] {
        let parsed = parse_feed(feed, mode, None).expect("unbound");
        assert_eq!(parsed.detected_format, "UNBOUND", "{mode:?}");
        assert_eq!(
            parsed.wildcard_domains.into_iter().collect::<Vec<_>>(),
            [
                "nx.example.com",
                "redirect.example.test",
                "refuse.example.org",
                "static.example.net",
            ],
            "{mode:?}"
        );
        assert_eq!(parsed.exact_count, 0);
        assert_eq!(parsed.skipped_count, 3, "{mode:?}");
    }
}

#[test]
fn dnsmasq_skips_bare_hash_and_ip_upstream_forwarders_in_auto_and_explicit_modes() {
    let feed = concat!(
        "local=/local.example.com/\n",
        "address=/address.example.org/0.0.0.0\n",
        "server=/server.example.net/\n",
        "server=/forward-hash.example.test/#\n",
        "server=/forward-v4.example.com/192.0.2.53\n",
        "server=/forward-v6.example.org/2001:db8::53\n",
        "server=/forward-port.example.net/192.0.2.53#5353\n",
    );
    for mode in [ParserMode::Dnsmasq, ParserMode::Auto] {
        let parsed = parse_feed(feed, mode, None).expect("dnsmasq");
        assert_eq!(parsed.detected_format, "DNSMASQ", "{mode:?}");
        assert_eq!(
            parsed.wildcard_domains.into_iter().collect::<Vec<_>>(),
            [
                "address.example.org",
                "local.example.com",
                "server.example.net"
            ],
            "{mode:?}"
        );
        assert_eq!(parsed.skipped_count, 4, "{mode:?}");
    }
}

#[test]
fn hosts_sinkholes_and_adblock_options_in_auto_mode_skip_cosmetic_and_exception_rules() {
    let hosts = concat!(
        "0.0.0.0 h1.example.com h2.example.org # trailing\n",
        "127.0.0.1 h3.example.net\n",
        "::1 h4.example.test\n",
        ":: h5.example.com\n",
        "127.0.0.1 localhost\n",
        "0.0.0.0 broadcasthost\n",
    );
    let parsed_hosts = parse_feed(hosts, ParserMode::Auto, None).expect("hosts auto");
    assert_eq!(parsed_hosts.detected_format, "HOSTS");
    assert_eq!(parsed_hosts.exact_count, 5);
    assert_eq!(parsed_hosts.wildcard_count, 0);
    assert!(!parsed_hosts.exact_domains.contains("localhost"));
    assert!(!parsed_hosts.exact_domains.contains("broadcasthost"));

    let adblock = concat!(
        "[Adblock Plus 2.0]\n",
        "||third.example.com^$third-party,important\n",
        "||plain.example.org^\n",
        "@@||allow.example.net^\n",
        "example.test##.cosmetic\n",
        "/^regex[0-9]+\\.example\\.com$/\n",
    );
    let parsed_abp = parse_feed(adblock, ParserMode::Auto, None).expect("adblock auto");
    assert_eq!(parsed_abp.detected_format, "ADBLOCK");
    assert_eq!(
        parsed_abp.wildcard_domains.into_iter().collect::<Vec<_>>(),
        ["plain.example.org"]
    );
    assert_eq!(parsed_abp.exact_count, 0);
    assert_eq!(parsed_abp.skipped_count, 4);
}

#[test]
fn json_arrays_of_strings_and_objects_and_jsonl_variants_import_complete_records() {
    let strings = r#"["a.example.test", "*.b.example.test", "A.Example.COM."]"#;
    let objects = r#"[{"domain":"obj1.example.com"}, {"domain":"*.obj2.example.org"}]"#;
    for mode in [ParserMode::Json, ParserMode::Auto] {
        let parsed = parse_feed(strings, mode, None).expect("json string array");
        assert_eq!(parsed.detected_format, "JSON", "{mode:?}");
        assert_eq!(
            parsed.exact_domains.into_iter().collect::<Vec<_>>(),
            ["a.example.com", "a.example.test"]
        );
        assert_eq!(
            parsed.wildcard_domains.into_iter().collect::<Vec<_>>(),
            ["b.example.test"]
        );

        let parsed = parse_feed(objects, mode, None).expect("json object array");
        assert_eq!(parsed.detected_format, "JSON", "{mode:?}");
        assert_eq!(
            parsed.exact_domains.into_iter().collect::<Vec<_>>(),
            ["obj1.example.com"]
        );
        assert_eq!(
            parsed.wildcard_domains.into_iter().collect::<Vec<_>>(),
            ["obj2.example.org"]
        );

        let per_line_objects =
            "{\"domain\":\"l1.example.com\"}\n{\"domain\":\"*.l2.example.org\"}\n";
        let parsed = parse_feed(per_line_objects, mode, None).expect("jsonl objects");
        assert_eq!(parsed.exact_count, 1, "{mode:?}");
        assert_eq!(parsed.wildcard_count, 1, "{mode:?}");

        let per_line_arrays = "[\"m1.example.com\"]\n[\"*.m2.example.org\", \"m3.example.net\"]\n";
        let parsed = parse_feed(per_line_arrays, mode, None).expect("jsonl arrays");
        assert_eq!(parsed.exact_count, 2, "{mode:?}");
        assert_eq!(parsed.wildcard_count, 1, "{mode:?}");
    }
}

#[test]
fn single_and_multi_member_zip_archives_concatenate_every_member() {
    fn build_zip(members: &[(&str, &str)]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, body) in members {
                zw.start_file(*name, opts).expect("start member");
                zw.write_all(body.as_bytes()).expect("write member");
            }
            zw.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    let single = build_zip(&[("only.txt", "single.example.com\n")]);
    let single_text = decode_text_lossy(&decompress_payload(&single, 4096).expect("single zip"));
    let parsed = parse_feed(&single_text, ParserMode::Auto, None).expect("parse single");
    assert_eq!(
        parsed.exact_domains.into_iter().collect::<Vec<_>>(),
        ["single.example.com"]
    );

    // Members without trailing newlines must not fuse their last/first lines together.
    let multi = build_zip(&[
        ("a.txt", "multi-a.example.com"),
        ("b.txt", "multi-b.example.org"),
        ("c.txt", "multi-c.example.net\n"),
    ]);
    let multi_text = decode_text_lossy(&decompress_payload(&multi, 4096).expect("multi zip"));
    let parsed = parse_feed(&multi_text, ParserMode::Auto, None).expect("parse multi");
    assert_eq!(
        parsed.exact_domains.into_iter().collect::<Vec<_>>(),
        [
            "multi-a.example.com",
            "multi-b.example.org",
            "multi-c.example.net"
        ]
    );
}

#[test]
fn stage_3f_context_scoped_adblock_and_cosmetic_markers() {
    let source = concat!(
        "||global.example.com^$all\r",
        "||plain.example.com^\r",
        "||one.example.com^$domain=news.example.org\r",
        "||two.example.com^$third-party\r",
        "||three.example.com^$script\r",
        "||four.example.com^$badfilter\r",
        "example.com##.hide\r",
        "example.org#@#.show\r",
        "example.net#?#.extended\r",
        "example.test#%#scriptlet()\r",
        "example.com#$#.style\r",
        "0.0.0.0 kept.example.org ## hosts comment\r",
    );
    let parsed = parse_feed(source, ParserMode::Auto, None).expect("auto");
    assert_eq!(
        parsed.wildcard_domains,
        BTreeSet::from([
            "global.example.com".to_owned(),
            "plain.example.com".to_owned(),
        ])
    );
    assert_eq!(
        parsed.exact_domains,
        BTreeSet::from(["kept.example.org".to_owned()])
    );
    assert_eq!(parsed.skipped_count, 9);
    assert_eq!(parsed.skip_breakdown.expect("stats").scoped_adblock, 9);

    let parsed = parse_feed(
        r#"["||one.example.com^$script","||safe.example.net^$all","||other.example.com^$domain=example.org"]"#,
        ParserMode::Json,
        None,
    ).expect("JSON");
    assert_eq!(
        parsed.wildcard_domains,
        BTreeSet::from(["safe.example.net".to_owned()])
    );
    assert_eq!(parsed.skipped_count, 2);
}

#[test]
fn stage_3f_refanging_comments_hosts_and_html_prefix() {
    let text = concat!(
        "tracker.example.com/a?url=http://other.example.net\r",
        "query.example.net?var=1\r",
        "hxxps[:]//i[.]example(.)org/part path\r",
        "0.0.0.0 hosts.example.net ; first # second\r",
        "::ffff:0.0.0.0 hosts.example.net // duplicate\r",
        "::ffff:127.0.0.1 mapped.example.net ! ignored\r",
        "255.255.255.255 broadcasthost\r",
        "fe80::1%lo0 localhost\r",
        "0.0.0.0 bad_!@#\r",
        "198.51.100.42\r",
        "node.localhost\r",
        "plain.example.com // a ; b # c\r",
        "# comment with <script>\r",
    );
    let parsed = parse_feed(text, ParserMode::Auto, None).expect("text");
    assert_eq!(parsed.exact_count, 6);
    assert_eq!(parsed.skipped_count, 3);
    let stats = parsed.skip_breakdown.expect("stats");
    assert_eq!(
        (
            stats.duplicates,
            stats.reserved_local,
            stats.ip_literals,
            stats.malformed
        ),
        (1, 3, 1, 1)
    );
    let late_html = format!("{}<html><body>challenge</body>", "! comment\r".repeat(300));
    assert!(matches!(
        parse_feed(&late_html, ParserMode::Auto, None),
        Err(ParseError::HtmlResponseDetected)
    ));
}

#[test]
fn stage_3f_rpz_origin_typed_csv_and_authoritative_json() {
    let zone = concat!(
        "$ORIGIN zone.example.test.\r",
        "@ IN CNAME rpz-drop.\r",
        "apex.example.org\t300\tIN\tCNAME . ; safe\r",
        "*.wild.example.net AAAA ::\r",
        "nested.example.com.zone.example.test. IN A 0.0.0.0\r",
        "outside.example.com. CNAME .\r",
    );
    let rpz = parse_feed(zone, ParserMode::Auto, None).expect("zone");
    assert_eq!(rpz.detected_format, "RPZ");
    assert_eq!(rpz.exact_count, 3);
    assert_eq!(rpz.wildcard_count, 1);
    assert_eq!(rpz.skipped_count, 1);
    assert!(rpz.exact_domains.contains("zone.example.test"));
    assert!(rpz.exact_domains.contains("nested.example.com"));

    let csv = concat!(
        "Indicator type,Indicator,Description\r",
        "URL,hxxps://url[.]example[.]net/p,keep\r",
        "Hostname,host.example.org,keep\r",
        "Hash,metadata.example.com,ignore\r",
        "IP,ignored.example.test,ignore\r",
    );
    let otx = parse_feed(csv, ParserMode::Auto, None).expect("OTX");
    assert_eq!(otx.detected_format, "CSV");
    assert_eq!(otx.exact_count, 2);
    assert_eq!(otx.skipped_count, 0);
    assert!(parse_feed(csv, ParserMode::Csv, Some(r#"{"column":"missing"}"#)).is_err());

    let headerless = "! ignored, \"quote\r\"first.example.net\"\r// ignored\rsecond.example.org\r";
    let parsed = parse_feed(headerless, ParserMode::Csv, None).expect("single column");
    assert_eq!(parsed.exact_count, 2);
    let positional = "# comment\rfirst.example.org,url\rsecond.example.net,description\r";
    let parsed = parse_feed(
        positional,
        ParserMode::Csv,
        Some(r#"{"column_index":0,"has_header":false}"#),
    )
    .expect("positional");
    assert_eq!(parsed.exact_count, 2);

    let json = concat!(
        "! generated feed\r",
        r#"{"network":{"hostname":"keep.example.com"},"domain":"fallback.example.com"}"#,
        "\r",
        r#"{"domain":"skip.example.org","metadata":{"url":"https://skip.example.net/"}}"#,
    );
    let parsed = parse_feed(
        json,
        ParserMode::Auto,
        Some(r#"{"field":"network.hostname"}"#),
    )
    .expect("JSON field");
    assert_eq!(
        parsed.exact_domains,
        BTreeSet::from(["keep.example.com".to_owned()])
    );
    assert_eq!(parsed.skipped_count, 1);
}

#[test]
fn explicit_modes_refang_dots_and_identify_strict_idna2008_domains() {
    for (mode, line) in [
        (ParserMode::Domains, "bücher[.]example(.)test"),
        (ParserMode::Wildcard, "*[.]bücher(.)example[.]test"),
        (ParserMode::Hosts, "0.0.0.0 bücher[.]example(.)test"),
        (ParserMode::Urls, "hxxps[:]//bücher[.]example(.)test/feed"),
    ] {
        let parsed = parse_feed(line, mode, None).expect("parsed");
        let domains = if mode == ParserMode::Wildcard {
            parsed.wildcard_domains
        } else {
            parsed.exact_domains
        };
        assert_eq!(
            domains,
            BTreeSet::from(["xn--bcher-kva.example.test".to_owned()])
        );
    }

    for invalid in [
        "☕.example.test",
        "xn--53h.example.test",
        "ｂad.example.test",
        "dis\u{ad}allowed.example.test",
        "a·l.example.test",
        "mix・latin.example.test",
        "a\u{200d}b.example.test",
        "\u{301}bad.example.test",
        "bu\u{308}cher.example.test",
        "bücher。example.test",
    ] {
        assert_eq!(normalize_domain(invalid), None, "{invalid}");
        assert_eq!(
            extract_domain_from_url(&format!("https://{invalid}/feed")),
            None,
            "{invalid}"
        );
    }
    for valid in [
        "l·l.example.test",
        "faß.example.test",
        "例・例.example.test",
        "xn--bcher-kva.example.test",
        "example.org",
    ] {
        assert!(normalize_domain(valid).is_some(), "{valid}");
    }
}

#[test]
fn exact_only_exclusions_across_all_formats() {
    let blocks = [
        "parent.example.test",
        "allow.parent.example.test",
        "child.allow.parent.example.test",
        "other.parent.example.test",
        "other.example.test",
        "subtree.other.example.test",
    ]
    .map(str::to_owned)
    .into();
    let exact = HashSet::from(["allow.parent.example.test".to_owned()]);
    let subtrees = HashSet::from(["subtree.other.example.test".to_owned()]);
    let sets = compile_domain_sets(&blocks, &BTreeSet::new(), &exact, &subtrees);
    let mut endpoint = CompiledEndpoint {
        endpoint_id: Uuid::new_v4(),
        name: "Exclusion scope".to_owned(),
        dedupe_subdomains_on_plain: false,
        include_header_comments: false,
        plain_domains: Arc::new(sets.plain_domains),
        recursive_domains: Arc::new(sets.recursive_domains),
        allow_exceptions: sets.allow_exceptions,
        excluded_count: sets.excluded_count,
        omitted_count: sets.omitted_count,
        serial: 1,
        generated_iso: "2026-11-25T00:00:00Z".to_owned(),
        revision: 1,
        last_modified: time::OffsetDateTime::UNIX_EPOCH,
        rendered: HashMap::new(),
    };
    verify_exact_only_text_formats(&mut endpoint);
    verify_companion_and_standalone_variants(&mut endpoint);
    assert!(
        endpoint
            .render(OutputFormat::Adblock)
            .expect("render feed")
            .body_str()
            .contains("@@||subtree.other.example.test^")
    );
    let folder: serde_json::Value = serde_json::from_str(
        endpoint
            .render(OutputFormat::ControlD)
            .expect("render feed")
            .body_str(),
    )
    .expect("folder JSON");
    assert_eq!(
        folder["rules"],
        serde_json::json!([
            { "PK": "other.example.test", "action": { "do": 0, "status": 1 } },
            { "PK": "parent.example.test", "action": { "do": 0, "status": 1 } },
            { "PK": "allow.parent.example.test", "action": { "do": 1, "status": 1 } },
            { "PK": "subtree.other.example.test", "action": { "do": 1, "status": 1 } }
        ])
    );
}

fn verify_exact_only_text_formats(endpoint: &mut CompiledEndpoint) {
    for (format, present, absent) in [
        (
            OutputFormat::OnlyDomains,
            ["parent.example.test", "child.allow.parent.example.test"],
            ["allow.parent.example.test", "subtree.other.example.test"],
        ),
        (
            OutputFormat::Hosts,
            [
                "0.0.0.0 parent.example.test",
                "0.0.0.0 child.allow.parent.example.test",
            ],
            [
                "0.0.0.0 allow.parent.example.test",
                "0.0.0.0 subtree.other.example.test",
            ],
        ),
        (
            OutputFormat::Wildcard,
            ["*.parent.example.test", "*.other.example.test"],
            [
                "*.allow.parent.example.test",
                "*.child.allow.parent.example.test",
            ],
        ),
        (
            OutputFormat::Rpz,
            [
                "*.parent.example.test CNAME .",
                "allow.parent.example.test CNAME rpz-passthru.",
            ],
            [
                "allow.parent.example.test CNAME .",
                "*.allow.parent.example.test CNAME rpz-passthru.",
            ],
        ),
        (
            OutputFormat::Adblock,
            ["||parent.example.test^", "@@||allow.parent.example.test^"],
            [
                "||allow.parent.example.test^",
                "@@|allow.parent.example.test^",
            ],
        ),
        (
            OutputFormat::Dnsmasq,
            [
                "local=/parent.example.test/",
                "server=/allow.parent.example.test/#",
            ],
            [
                "local=/allow.parent.example.test/",
                "local=/child.allow.parent.example.test/",
            ],
        ),
        (
            OutputFormat::Unbound,
            [
                "local-zone: \"parent.example.test.\" always_nxdomain",
                "local-zone: \"allow.parent.example.test.\" transparent",
            ],
            [
                "local-zone: \"allow.parent.example.test.\" always_nxdomain",
                "local-zone: \"child.allow.parent.example.test.\" always_nxdomain",
            ],
        ),
    ] {
        let body = endpoint
            .render(format)
            .expect("render feed")
            .body_str()
            .to_owned();
        for line in present {
            assert!(
                body.lines().any(|actual| actual == line),
                "{format:?}: {body}"
            );
        }
        for line in absent {
            assert!(
                !body.lines().any(|actual| actual == line),
                "{format:?}: {body}"
            );
        }
    }
}

fn verify_companion_and_standalone_variants(endpoint: &mut CompiledEndpoint) {
    let wildcard_exceptions = endpoint
        .render_with_variant(OutputFormat::Wildcard, FeedVariant::Exceptions)
        .expect("wildcard exceptions");
    assert_eq!(
        wildcard_exceptions.body_str(),
        "allow.parent.example.test\nsubtree.other.example.test\n"
    );
    assert_eq!(wildcard_exceptions.domain_count, 2);
    assert!(wildcard_exceptions.gzip_body.is_some());

    let onlydomains_exceptions = endpoint
        .render_with_variant(OutputFormat::OnlyDomains, FeedVariant::Exceptions)
        .expect("onlydomains exceptions");
    assert_eq!(
        onlydomains_exceptions.body_str(),
        "allow.parent.example.test\nsubtree.other.example.test\n"
    );

    let wildcard_standalone = endpoint
        .render_with_variant(OutputFormat::Wildcard, FeedVariant::Standalone)
        .expect("wildcard standalone");
    let wildcard_lines: Vec<&str> = wildcard_standalone.body_str().lines().collect();
    assert_eq!(
        wildcard_lines,
        [
            "*.child.allow.parent.example.test",
            "other.example.test",
            "*.other.parent.example.test",
            "parent.example.test",
        ]
    );

    let onlydomains_standalone = endpoint
        .render_with_variant(OutputFormat::OnlyDomains, FeedVariant::Standalone)
        .expect("onlydomains standalone");
    let onlydomains_lines: Vec<&str> = onlydomains_standalone.body_str().lines().collect();
    assert_eq!(
        onlydomains_lines,
        [
            "child.allow.parent.example.test",
            "other.parent.example.test"
        ]
    );
}

#[test]
fn standalone_and_exceptions_cover_cas_b_and_cas_c_edge_cases() {
    let blocks = [
        "example.com",
        "safe.example.com",
        "deep.safe.example.com",
        "login.example.com",
        "excluded-apex.example.org",
        "keep.excluded-apex.example.org",
        "allow.excluded-apex.example.org",
    ]
    .map(str::to_owned)
    .into();
    let exact = HashSet::from([
        "login.example.com".to_owned(),
        "excluded-apex.example.org".to_owned(),
        "allow.excluded-apex.example.org".to_owned(),
        "unrelated.example.net".to_owned(),
    ]);
    let sets = compile_domain_sets(&blocks, &BTreeSet::new(), &exact, &HashSet::new());
    let mut ep = CompiledEndpoint {
        endpoint_id: Uuid::new_v4(),
        name: "Cas B/C edge".to_owned(),
        dedupe_subdomains_on_plain: true,
        include_header_comments: true,
        plain_domains: Arc::new(sets.plain_domains),
        recursive_domains: Arc::new(sets.recursive_domains),
        allow_exceptions: sets.allow_exceptions,
        excluded_count: sets.excluded_count,
        omitted_count: sets.omitted_count,
        serial: 7,
        generated_iso: "2026-12-02T00:00:00Z".to_owned(),
        revision: 1,
        last_modified: time::OffsetDateTime::UNIX_EPOCH,
        rendered: HashMap::new(),
    };

    let exc = ep
        .render_with_variant(OutputFormat::OnlyDomains, FeedVariant::Exceptions)
        .expect("exceptions feed");
    assert!(
        exc.body_str()
            .starts_with("# Title: simply_dns_list - Cas B/C edge\n")
    );
    let exc_domains: Vec<&str> = exc
        .body_str()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .collect();
    assert_eq!(exc_domains, ["login.example.com"]);

    let wild_standalone = ep
        .render_with_variant(OutputFormat::Wildcard, FeedVariant::Standalone)
        .expect("wildcard standalone");
    let wild_domains: Vec<&str> = wild_standalone
        .body_str()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .collect();
    assert_eq!(
        wild_domains,
        [
            "example.com",
            "*.keep.excluded-apex.example.org",
            "*.safe.example.com",
        ]
    );

    let only_standalone = ep
        .render_with_variant(OutputFormat::OnlyDomains, FeedVariant::Standalone)
        .expect("onlydomains standalone");
    let only_domains: Vec<&str> = only_standalone
        .body_str()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .collect();
    assert_eq!(
        only_domains,
        ["keep.excluded-apex.example.org", "safe.example.com"]
    );

    assert!(
        ep.render_with_variant(OutputFormat::Hosts, FeedVariant::Standalone)
            .is_err()
    );
    assert!(
        ep.render_with_variant(OutputFormat::Rpz, FeedVariant::Exceptions)
            .is_err()
    );
}

#[tokio::test]
async fn compiled_rpz_preserves_blocked_wildcard_under_exact_excluded_child()
-> Result<(), Box<dyn std::error::Error>> {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};
    use simply_dns_list::cache::DnsCache;
    use simply_dns_list::entities::{
        api_key, exclusion_entry, exclusion_group, export_endpoint, export_endpoint_group,
    };
    use simply_dns_list::{db, timestamps};

    let db = db::connect("sqlite::memory:").await?;
    db::run_migrations(&db).await?;
    let now = timestamps::now_utc();
    let owner = api_key::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("RPZ owner".to_owned()),
        prefix: Set("fixture".to_owned()),
        key_hash: Set(Uuid::new_v4().to_string()),
        signing_secret_encrypted: Set(String::new()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;
    let (group, source) = seed_rpz_source(&db, now).await?;
    let exclusion = exclusion_group::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("Apex exception".to_owned()),
        is_global: Set(true),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;
    let child = "sub.ancestor.example.test";
    exclusion_entry::ActiveModel {
        id: Set(Uuid::new_v4()),
        exclusion_group_id: Set(exclusion.id),
        domain: Set(child.to_owned()),
        match_subdomains: Set(false),
        created_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;
    let endpoint = export_endpoint::ActiveModel {
        id: Set(Uuid::new_v4()),
        owner_key_id: Set(owner.id),
        name: Set("RPZ endpoint".to_owned()),
        token_digest: Set(Uuid::new_v4().to_string()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;
    export_endpoint_group::ActiveModel {
        endpoint_id: Set(endpoint.id),
        list_group_id: Set(group.id),
    }
    .insert(&db)
    .await?;

    let cache = DnsCache::new();
    cache
        .set_source_snapshot(
            &db,
            source.id,
            vec![],
            vec!["ancestor.example.test".to_owned(), child.to_owned()],
        )
        .await?;
    let (rendered, excluded_count) = cache
        .get_rendered_endpoint(endpoint.id, OutputFormat::Rpz)
        .await?
        .expect("production RPZ feed");

    let records: Vec<_> = rendered
        .body_str()
        .lines()
        .filter(|line| line.contains(" CNAME "))
        .collect();
    assert_eq!(
        records,
        [
            "ancestor.example.test CNAME .",
            "*.ancestor.example.test CNAME .",
            "*.sub.ancestor.example.test CNAME .",
            "sub.ancestor.example.test CNAME rpz-passthru.",
        ]
    );
    assert_eq!(excluded_count, 1);
    Ok(())
}

async fn seed_rpz_source(
    db: &sea_orm::DatabaseConnection,
    now: time::PrimitiveDateTime,
) -> Result<
    (
        simply_dns_list::entities::list_group::Model,
        simply_dns_list::entities::list_source::Model,
    ),
    sea_orm::DbErr,
> {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};
    use simply_dns_list::entities::{list_group, list_source};

    let group = list_group::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("RPZ blocks".to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(db)
    .await?;
    let source = list_source::ActiveModel {
        id: Set(Uuid::new_v4()),
        group_id: Set(group.id),
        name: Set("RPZ source".to_owned()),
        source_kind: Set("MANUAL".to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(db)
    .await?;
    Ok((group, source))
}

#[tokio::test]
async fn squidguard_categories_use_banlist_slugs_dedup_fallback_and_reuse_generation()
-> Result<(), Box<dyn std::error::Error>> {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};
    use simply_dns_list::cache::DnsCache;
    use simply_dns_list::entities::{api_key, export_endpoint, export_endpoint_group, list_group};
    use simply_dns_list::stream_analyzer::StreamAnalyzer;
    use simply_dns_list::{db, timestamps};

    let db = db::connect("sqlite::memory:").await?;
    db::run_migrations(&db).await?;
    let now = timestamps::now_utc();
    let owner = api_key::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("SG owner".to_owned()),
        prefix: Set("sgfixture".to_owned()),
        key_hash: Set(Uuid::new_v4().to_string()),
        signing_secret_encrypted: Set(String::new()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;

    let group = list_group::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("Ignored Group Title".to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;
    let src_colliding_a = seed_sg_source(&db, group.id, "../Ads Feed!", now).await?;
    let src_colliding_b = seed_sg_source(&db, group.id, "Ads Feed", now).await?;
    let src_traversal = seed_sg_source(&db, group.id, "../../Phish: List.pdf", now).await?;

    let ep_multi = export_endpoint::ActiveModel {
        id: Set(Uuid::new_v4()),
        owner_key_id: Set(owner.id),
        name: Set("SG multi".to_owned()),
        default_format: Set("squidguard".to_owned()),
        token_digest: Set(Uuid::new_v4().to_string()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&db)
    .await?;
    export_endpoint_group::ActiveModel {
        endpoint_id: Set(ep_multi.id),
        list_group_id: Set(group.id),
    }
    .insert(&db)
    .await?;

    let cache = DnsCache::new();
    for (src_id, dom) in [
        (src_colliding_a.id, "ads-a.example.com"),
        (src_colliding_b.id, "ads-b.example.org"),
        (src_traversal.id, "phish.example.net"),
    ] {
        cache
            .set_source_snapshot(&db, src_id, vec![dom.to_owned()], vec![])
            .await?;
    }

    verify_sg_fallbacks(&db, &cache, owner.id, now).await?;

    let (sg_initial, _) = cache
        .get_rendered_endpoint(ep_multi.id, OutputFormat::SquidGuard)
        .await?
        .expect("sg initial");
    let mut analyzer = StreamAnalyzer::new(65_536);
    analyzer.feed_chunk(sg_initial.as_bytes())?;
    let parsed_archive = analyzer.finish()?;
    let mut expected_paths = vec![
        format!("ads-feed_{}/domains", src_colliding_a.id.simple()),
        format!("ads-feed_{}/domains", src_colliding_b.id.simple()),
        "phish-list-pdf/domains".to_owned(),
    ];
    expected_paths.sort();
    assert_eq!(parsed_archive.tar_paths(), expected_paths);
    assert!(
        parsed_archive
            .tar_paths()
            .iter()
            .all(|path| !path.contains("ignored-group"))
    );

    verify_sg_reuse_generation(&db, &cache, ep_multi.id, src_traversal, &sg_initial.etag).await
}

async fn verify_sg_reuse_generation(
    db: &sea_orm::DatabaseConnection,
    cache: &simply_dns_list::cache::DnsCache,
    ep_id: Uuid,
    src_traversal: simply_dns_list::entities::list_source::Model,
    initial_sg_etag: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, IntoActiveModel};
    use simply_dns_list::stream_analyzer::StreamAnalyzer;

    let (plain_initial, _) = cache
        .get_rendered_endpoint(ep_id, OutputFormat::OnlyDomains)
        .await?
        .expect("plain initial");
    let (rev_initial, lm_initial) = cache
        .endpoint_revision_and_last_modified(ep_id)
        .await
        .expect("rev initial");

    cache.recompile_all_from_db(db).await?;
    assert_eq!(
        cache.endpoint_revision_and_last_modified(ep_id).await,
        Some((rev_initial, lm_initial))
    );

    let mut rename_model = src_traversal.into_active_model();
    rename_model.name = Set("Malware Feed".to_owned());
    rename_model.update(db).await?;
    cache.recompile_all_from_db(db).await?;

    assert_eq!(
        cache
            .endpoint_revision_and_last_modified(ep_id)
            .await
            .map(|(rev, _)| rev),
        Some(rev_initial + 1)
    );
    let (plain_after, _) = cache
        .get_rendered_endpoint(ep_id, OutputFormat::OnlyDomains)
        .await?
        .expect("plain after");
    assert_eq!(plain_after.etag, plain_initial.etag);

    let (sg_after, _) = cache
        .get_rendered_endpoint(ep_id, OutputFormat::SquidGuard)
        .await?
        .expect("sg after");
    assert_ne!(sg_after.etag, initial_sg_etag);
    let mut after_analyzer = StreamAnalyzer::new(65_536);
    after_analyzer.feed_chunk(sg_after.as_bytes())?;
    let after_finished = after_analyzer.finish()?;
    let after_paths = after_finished.tar_paths();
    assert!(after_paths.contains(&"malware-feed/domains".to_owned()));
    assert!(!after_paths.contains(&"phish-list-pdf/domains".to_owned()));
    Ok(())
}

async fn seed_sg_source(
    db: &sea_orm::DatabaseConnection,
    group_id: Uuid,
    name: &str,
    now: time::PrimitiveDateTime,
) -> Result<simply_dns_list::entities::list_source::Model, sea_orm::DbErr> {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};
    use simply_dns_list::entities::list_source;

    list_source::ActiveModel {
        id: Set(Uuid::new_v4()),
        group_id: Set(group_id),
        name: Set(name.to_owned()),
        source_kind: Set("MANUAL".to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(db)
    .await
}

async fn verify_sg_fallbacks(
    db: &sea_orm::DatabaseConnection,
    cache: &simply_dns_list::cache::DnsCache,
    owner_id: Uuid,
    now: time::PrimitiveDateTime,
) -> Result<(), Box<dyn std::error::Error>> {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};
    use simply_dns_list::entities::{export_endpoint, export_endpoint_group, list_group};
    use simply_dns_list::stream_analyzer::StreamAnalyzer;

    let ep_empty = export_endpoint::ActiveModel {
        id: Set(Uuid::new_v4()),
        owner_key_id: Set(owner_id),
        name: Set("SG fallback".to_owned()),
        default_format: Set("squidguard".to_owned()),
        token_digest: Set(Uuid::new_v4().to_string()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(db)
    .await?;

    let group_reserved = list_group::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("Reserved Group".to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(db)
    .await?;
    let src_reserved = seed_sg_source(db, group_reserved.id, "README", now).await?;
    let ep_reserved = export_endpoint::ActiveModel {
        id: Set(Uuid::new_v4()),
        owner_key_id: Set(owner_id),
        name: Set("SG reserved".to_owned()),
        default_format: Set("squidguard".to_owned()),
        token_digest: Set(Uuid::new_v4().to_string()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(db)
    .await?;
    export_endpoint_group::ActiveModel {
        endpoint_id: Set(ep_reserved.id),
        list_group_id: Set(group_reserved.id),
    }
    .insert(db)
    .await?;
    cache
        .set_source_snapshot(
            db,
            src_reserved.id,
            vec!["reserved.example.test".to_owned()],
            vec![],
        )
        .await?;

    for ep_id in [ep_empty.id, ep_reserved.id] {
        let (sg, _) = cache
            .get_rendered_endpoint(ep_id, OutputFormat::SquidGuard)
            .await?
            .expect("fallback sg");
        let mut analyzer = StreamAnalyzer::new(65_536);
        analyzer.feed_chunk(sg.as_bytes())?;
        assert_eq!(analyzer.finish()?.tar_paths(), ["blocklist/domains"]);
    }
    Ok(())
}
