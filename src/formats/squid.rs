use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::net::IpAddr;

use flate2::{Compression, write::GzEncoder};

use super::{
    ExclusionRule, FeedVariant, OutputFormat, RenderMetadata, RenderedFeed, compress_gzip_bytes,
    feed_etag_with_categories,
};
use crate::domain::strict_ancestors;

pub(crate) fn safe_slug(name: &str) -> String {
    let slug: String = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .chars()
        .take(64)
        .collect();
    let slug = slug.trim_end_matches('-').to_ascii_lowercase();
    match slug.as_str() {
        "" | "readme" | "license" | "usage" | "categories" | "copyright" => "blocklist".to_owned(),
        _ => slug,
    }
}

fn normalize(domain: &str) -> Option<String> {
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    // Check the input before IDNA can map away whitespace or other invalid characters.
    if domain.chars().any(|ch| {
        ch.is_whitespace()
            || ch.is_control()
            || matches!(ch, '\u{feff}' | '#' | ';' | '/' | '|' | ':')
    }) {
        return None;
    }
    let lowercase = domain.to_ascii_lowercase();
    let ascii =
        if lowercase.is_ascii() && !lowercase.split('.').any(|label| label.starts_with("xn--")) {
            lowercase
        } else {
            crate::idna2008::domain_to_ascii(&lowercase)?
        };
    (ascii.len() <= 253
        && ascii.contains('.')
        && ascii.parse::<IpAddr>().is_err()
        && ascii.split('.').all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        }))
    .then_some(ascii)
}

fn squid_domains<'a>(
    domains: impl IntoIterator<Item = &'a str>,
    exclusions: &[ExclusionRule],
) -> Vec<String> {
    let normalized_exclusions: Vec<(String, bool)> = exclusions
        .iter()
        .filter_map(|rule| normalize(&rule.domain).map(|domain| (domain, rule.match_subdomains)))
        .collect();
    let exact: HashSet<_> = normalized_exclusions
        .iter()
        .map(|(domain, _)| domain.as_str())
        .collect();
    let subtree: HashSet<_> = normalized_exclusions
        .iter()
        .filter(|(_, match_subdomains)| *match_subdomains)
        .map(|(domain, _)| domain.as_str())
        .collect();
    let unsafe_parents: HashSet<_> = exact
        .iter()
        .flat_map(|domain| strict_ancestors(domain))
        .collect();
    let valid: HashSet<_> = domains
        .into_iter()
        .filter_map(normalize)
        .filter(|domain| {
            !exact.contains(domain.as_str())
                && !unsafe_parents.contains(domain.as_str())
                && !strict_ancestors(domain).any(|parent| subtree.contains(parent))
        })
        .collect();
    let mut reduced: Vec<_> = valid
        .iter()
        .filter(|domain| !strict_ancestors(domain).any(|parent| valid.contains(parent)))
        .cloned()
        .collect();
    reduced.sort_unstable_by(|a, b| a.rsplit('.').cmp(b.rsplit('.')));
    reduced
}

pub(super) fn render_acl(
    domains: &[String],
    exclusions: &[ExclusionRule],
    format: OutputFormat,
    leading_dot: bool,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    render_acl_with_categories(
        domains.iter().map(String::as_str),
        exclusions,
        format,
        leading_dot,
        None,
        meta,
        last_modified,
    )
}

pub(crate) fn render_acl_filtered<'a>(
    domains: impl IntoIterator<Item = &'a str>,
    exclusions: &[ExclusionRule],
    format: OutputFormat,
    leading_dot: bool,
    selected_categories: &[String],
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    render_acl_with_categories(
        domains,
        exclusions,
        format,
        leading_dot,
        Some(selected_categories),
        meta,
        last_modified,
    )
}

fn render_acl_with_categories<'a>(
    domains: impl IntoIterator<Item = &'a str>,
    exclusions: &[ExclusionRule],
    format: OutputFormat,
    leading_dot: bool,
    selected_categories: Option<&[String]>,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    let domains = squid_domains(domains, exclusions);
    let mut body = String::new();
    for domain in &domains {
        if leading_dot {
            body.push('.');
        }
        body.push_str(domain);
        body.push('\n');
    }
    let gzip_body = Some(compress_gzip_bytes(body.as_bytes())?);
    let variant = FeedVariant::List { leading_dot };
    Ok(RenderedFeed {
        format,
        etag: feed_etag_with_categories(
            meta.endpoint_id,
            format,
            variant,
            selected_categories,
            body.as_bytes(),
        ),
        body: axum::body::Bytes::from(body),
        archive: None,
        gzip_body,
        last_modified,
        domain_count: domains.len(),
    })
}

pub(crate) fn render_squidguard<'a>(
    categories: BTreeMap<String, impl IntoIterator<Item = &'a str>>,
    exclusions: &[ExclusionRule],
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    render_squidguard_with_filter(categories, exclusions, None, meta, last_modified)
}

pub(crate) fn render_squidguard_filtered<'a>(
    categories: BTreeMap<String, impl IntoIterator<Item = &'a str>>,
    exclusions: &[ExclusionRule],
    selected_categories: &[String],
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    render_squidguard_with_filter(
        categories,
        exclusions,
        Some(selected_categories),
        meta,
        last_modified,
    )
}

fn render_squidguard_with_filter<'a>(
    categories: BTreeMap<String, impl IntoIterator<Item = &'a str>>,
    exclusions: &[ExclusionRule],
    selected_categories: Option<&[String]>,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut body = String::new();
    let mut domain_count = 0;
    if categories.is_empty() {
        write_ustar_member(&mut encoder, "blocklist/domains", b"")?;
    }
    for (category, candidates) in categories {
        let start = body.len();
        let domains = squid_domains(candidates, exclusions);
        domain_count += domains.len();
        for domain in domains {
            body.push_str(&domain);
            body.push('\n');
        }
        write_ustar_member(
            &mut encoder,
            &format!("{category}/domains"),
            &body.as_bytes()[start..],
        )?;
    }
    encoder.write_all(&[0; 1024])?;
    let archive = encoder.finish()?;
    let format = OutputFormat::SquidGuard;
    let variant = FeedVariant::List { leading_dot: false };
    Ok(RenderedFeed {
        format,
        etag: feed_etag_with_categories(
            meta.endpoint_id,
            format,
            variant,
            selected_categories,
            &archive,
        ),
        body: axum::body::Bytes::from(body),
        archive: Some(archive.into()),
        gzip_body: None,
        last_modified,
        domain_count,
    })
}

fn write_ustar_member(out: &mut impl Write, path: &str, data: &[u8]) -> io::Result<()> {
    let mut header = [0u8; 512];
    let name = header[..100]
        .get_mut(..path.len())
        .ok_or_else(|| io::Error::other("USTAR member name exceeds 100 bytes"))?;
    name.copy_from_slice(path.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size = format!("{:011o}\0", data.len());
    if size.len() != 12 {
        return Err(io::Error::other(
            "USTAR member exceeds the POSIX size field",
        ));
    }
    header[124..136].copy_from_slice(size.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    out.write_all(&header)?;
    out.write_all(data)?;
    let padding = (512 - data.len() % 512) % 512;
    out.write_all(&[0; 512][..padding])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{render_feed, render_feed_variant};

    fn metadata() -> RenderMetadata<'static> {
        RenderMetadata {
            endpoint_id: uuid::Uuid::nil(),
            endpoint_name: "Stage 6S",
            include_header_comments: true,
            serial: 1,
            generated_iso: "",
        }
    }

    #[test]
    fn squid_normalizes_validates_and_reduces_domains_after_exclusions() -> io::Result<()> {
        let max = format!(
            "{}.{}.{}.{}.example.test",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(48)
        );
        assert_eq!(max.len(), 253);
        let invalid_length = format!("x{max}");
        let invalid_label = format!("{}.example.test", "a".repeat(64));
        let domains = [
            ".EXAMPLE.COM",
            "a.b.example.com",
            "example.com",
            "example.org",
            "app.example.org",
            "updates.app.example.org",
            "exact.example.org",
            "under.exact.example.org",
            "safe.example.org",
            "a.z.example.net",
            "z.a.example.net",
            "bücher.example.test",
            ".XN--BCHER-KVA.example.test",
            "",
            "#note.example.test",
            "192.0.2.10",
            "2001:db8::1",
            "bad.example.test:443",
            "bad.example.test ",
            "bad.example.test\r",
            "\u{feff}bad.example.test",
            "bad.example.test/a",
            "bad.example.test|x",
            "bad.example.test;x",
            "..bad.example.test",
            "bad.example.test.",
            "bad-.example.test",
            "-bad.example.test",
            "bad_name.example.test",
            "xn--53h.example.test",
            &invalid_label,
            &invalid_length,
            &max,
        ]
        .map(str::to_owned);
        let exclusions = [
            ExclusionRule {
                domain: ".APP.EXAMPLE.ORG".to_owned(),
                match_subdomains: true,
            },
            ExclusionRule {
                domain: "EXACT.example.org".to_owned(),
                match_subdomains: false,
            },
        ];
        let bare = render_feed(&domains, &exclusions, OutputFormat::Squid, &metadata())?;
        assert_eq!(
            bare.body_str().lines().collect::<Vec<_>>(),
            [
                "example.com",
                "z.a.example.net",
                "a.z.example.net",
                "under.exact.example.org",
                "safe.example.org",
                max.as_str(),
                "xn--bcher-kva.example.test",
            ]
        );
        assert_eq!(bare.domain_count, 7);
        assert!(bare.gzip_body.is_some());
        let dotted = render_feed_variant(
            &domains,
            &exclusions,
            OutputFormat::Squid,
            true,
            &metadata(),
            time::OffsetDateTime::UNIX_EPOCH,
        )?;
        let native = render_feed(&domains, &exclusions, OutputFormat::SquidDot, &metadata())?;
        assert_eq!(dotted.body, native.body);
        assert!(
            bare.body_str()
                .lines()
                .zip(dotted.body_str().lines())
                .all(|(bare, dot)| dot.strip_prefix('.') == Some(bare))
        );
        assert_ne!(bare.etag, dotted.etag);
        assert_ne!(native.etag, dotted.etag);
        Ok(())
    }

    #[test]
    fn aliases_extensions_and_empty_validator_variation() -> Result<(), Box<dyn std::error::Error>>
    {
        for (format, aliases) in [
            (
                OutputFormat::Squid,
                ["squid", "opnsense-squid", "squid-acl", "squidacl"].as_slice(),
            ),
            (
                OutputFormat::SquidDot,
                [
                    "squiddot",
                    "squid-dot",
                    "squid_dot",
                    "dstdomain",
                    "squid-dstdomain",
                    "squid_dstdomain",
                ]
                .as_slice(),
            ),
            (
                OutputFormat::SquidGuard,
                ["squidguard", "squid-guard", "squid_guard", "ut1"].as_slice(),
            ),
        ] {
            for alias in aliases {
                assert_eq!(alias.parse::<OutputFormat>()?, format);
                assert_eq!(
                    serde_json::from_value::<OutputFormat>(serde_json::json!(alias))?,
                    format
                );
            }
            assert!(format.blocks_subdomains_recursively());
            for rejected in ["txt", "json", "pdf", "doc"] {
                assert!(!format.accepts_extension(rejected));
            }
            assert!(format.accepts_extension(format.file_extension()));
            assert_eq!(format.accepts_extension("domains"), format.is_squid_acl());
        }
        let bare = render_feed(&[], &[], OutputFormat::Squid, &metadata())?;
        let dotted = render_feed_variant(
            &[],
            &[],
            OutputFormat::Squid,
            true,
            &metadata(),
            time::OffsetDateTime::UNIX_EPOCH,
        )?;
        assert_eq!(bare.body, dotted.body);
        assert_ne!(bare.etag, dotted.etag);
        Ok(())
    }

    #[test]
    fn archive_contains_only_sorted_category_domain_members()
    -> Result<(), Box<dyn std::error::Error>> {
        let categories = BTreeMap::from([
            (
                "category-a".to_owned(),
                vec!["sub.example.org", "example.org"],
            ),
            (
                "category-b".to_owned(),
                vec!["sub.example.org", "example.net"],
            ),
        ]);
        let ts = time::OffsetDateTime::UNIX_EPOCH;
        let rendered = render_squidguard(categories.clone(), &[], &metadata(), ts)?;
        assert_eq!(
            rendered,
            render_squidguard(categories, &[], &metadata(), ts)?
        );
        assert_eq!(rendered.gzip_body, None);
        assert_eq!(rendered.domain_count, 3);
        let mut analyzer = crate::stream_analyzer::StreamAnalyzer::new(8192);
        for chunk in rendered.as_bytes().chunks(17) {
            analyzer.feed_chunk(chunk)?;
        }
        let archive = analyzer.finish()?;
        assert_eq!(
            archive.tar_paths,
            ["category-a/domains", "category-b/domains"]
        );
        assert_eq!(
            archive.members,
            [
                b"example.org\n".to_vec(),
                b"example.net\nsub.example.org\n".to_vec(),
            ]
        );
        let rendered = render_feed(
            &["example.com".to_owned()],
            &[],
            OutputFormat::SquidGuard,
            &metadata(),
        )?;
        let mut analyzer = crate::stream_analyzer::StreamAnalyzer::new(8192);
        analyzer.feed_chunk(rendered.as_bytes())?;
        assert_eq!(analyzer.finish()?.tar_paths, ["blocklist/domains"]);
        Ok(())
    }

    #[test]
    fn slugs_keep_names_safe_for_files_and_headers() {
        for name in [" README ", "..\\license", "USAGE", "categories", "©"] {
            assert_eq!(safe_slug(name), "blocklist");
        }
        assert_eq!(
            safe_slug(" ../Some Folder: Gr oup.pdf\r\n"),
            "some-folder-gr-oup-pdf"
        );
        assert_eq!(safe_slug(&"a".repeat(80)).len(), 64);
    }
}
