//! Multi-format DNS blocklist renderers (`onlydomains`, `wildcard`, `adblock`, `dnsmasq`, `rpz`,
//! `hosts`, `unbound`, `controld`, `squid`, `squiddot`, `squidguard`) with deterministic SHA-256 `ETag`
//! generation, companion `exceptions.txt`, `?mode=standalone`, and pre-compressed gzip wire payloads.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::str::FromStr;

use axum::body::Bytes;
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

mod squid;
pub(crate) use squid::{
    render_acl_filtered, render_squidguard, render_squidguard_filtered, safe_slug,
};

/// Canonical output formats supported by `simply_dns_list`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Bare sorted domains (`ads.example.com`), 1 per line (also aliased as `"domains"`).
    #[default]
    OnlyDomains,
    /// Wildcard prefix (`*.ads.example.com`), 1 per line.
    Wildcard,
    /// Adblock Plus / `AdGuard` syntax (`[Adblock Plus]` + `||ads.example.com^`).
    Adblock,
    /// `dnsmasq` local NXDOMAIN syntax (`local=/ads.example.com/`).
    Dnsmasq,
    /// RFC-compliant BIND Response Policy Zone (`ads.example.com CNAME .` + `*.ads.example.com CNAME .`).
    Rpz,
    /// `/etc/hosts` sinkhole syntax (`0.0.0.0 ads.example.com`).
    Hosts,
    /// Unbound `local-zone: "ads.example.com." always_nxdomain`.
    Unbound,
    /// Control D Custom Rules Folder JSON (`{"group": ..., "rules": [{"PK": ...}]}`).
    #[serde(alias = "control-d", alias = "control_d")]
    ControlD,
    /// Bare domain ACL for `OPNsense` Squid, with an optional leading dot.
    #[serde(alias = "opnsense-squid", alias = "squid-acl", alias = "squidacl")]
    Squid,
    /// Leading-dot domain ACL for Squid `dstdomain` and `ssl::server_name`.
    #[serde(
        alias = "squid-dot",
        alias = "squid_dot",
        alias = "dstdomain",
        alias = "squid-dstdomain",
        alias = "squid_dstdomain"
    )]
    SquidDot,
    /// Gzipped USTAR archive of `SquidGuard` category domain lists.
    #[serde(alias = "squid-guard", alias = "squid_guard", alias = "ut1")]
    SquidGuard,
}

impl OutputFormat {
    /// Canonical lowercase format tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnlyDomains => "onlydomains",
            Self::Wildcard => "wildcard",
            Self::Adblock => "adblock",
            Self::Dnsmasq => "dnsmasq",
            Self::Rpz => "rpz",
            Self::Hosts => "hosts",
            Self::Unbound => "unbound",
            Self::ControlD => "controld",
            Self::Squid => "squid",
            Self::SquidDot => "squiddot",
            Self::SquidGuard => "squidguard",
        }
    }

    /// HTTP `Content-Type` header value returned for rendered feeds in this format.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::ControlD => "application/json; charset=utf-8",
            Self::SquidGuard => "application/gzip",
            Self::OnlyDomains
            | Self::Wildcard
            | Self::Adblock
            | Self::Dnsmasq
            | Self::Rpz
            | Self::Hosts
            | Self::Unbound
            | Self::Squid
            | Self::SquidDot => "text/plain; charset=utf-8",
        }
    }

    /// Canonical file extension for advertised URLs and download names.
    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::ControlD => "json",
            Self::Squid | Self::SquidDot => "acl",
            Self::SquidGuard => "tar.gz",
            Self::OnlyDomains
            | Self::Wildcard
            | Self::Adblock
            | Self::Dnsmasq
            | Self::Rpz
            | Self::Hosts
            | Self::Unbound => "txt",
        }
    }

    /// Whether this format accepts the URL extension.
    #[must_use]
    pub fn accepts_extension(self, extension: &str) -> bool {
        extension == self.file_extension() || (self.is_squid_acl() && extension == "domains")
    }

    pub(crate) const fn is_squid_acl(self) -> bool {
        matches!(self, Self::Squid | Self::SquidDot)
    }

    pub(crate) const fn is_squid_family(self) -> bool {
        self.is_squid_acl() || matches!(self, Self::SquidGuard)
    }

    /// Whether this format supports companion `exceptions.txt` and `?mode=standalone`.
    #[must_use]
    pub const fn supports_companion_or_standalone(self) -> bool {
        matches!(self, Self::OnlyDomains | Self::Wildcard)
    }

    /// Whether exports fold child domains into a present parent.
    #[must_use]
    pub const fn blocks_subdomains_recursively(self) -> bool {
        matches!(
            self,
            Self::Wildcard
                | Self::Adblock
                | Self::Dnsmasq
                | Self::Rpz
                | Self::Unbound
                | Self::ControlD
                | Self::Squid
                | Self::SquidDot
                | Self::SquidGuard
        )
    }

    /// Whether the wire format supports passthrough rules under a blocked parent.
    #[must_use]
    pub const fn supports_allow_exceptions(self) -> bool {
        matches!(
            self,
            Self::Adblock | Self::Dnsmasq | Self::Rpz | Self::Unbound | Self::ControlD
        )
    }

    /// All 11 canonical formats in display order.
    pub const ALL: [Self; 11] = [
        Self::OnlyDomains,
        Self::Wildcard,
        Self::Adblock,
        Self::Dnsmasq,
        Self::Rpz,
        Self::Hosts,
        Self::Unbound,
        Self::ControlD,
        Self::Squid,
        Self::SquidDot,
        Self::SquidGuard,
    ];
}

impl FromStr for OutputFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "onlydomains" | "domains" => Ok(Self::OnlyDomains),
            "wildcard" => Ok(Self::Wildcard),
            "adblock" | "abp" => Ok(Self::Adblock),
            "dnsmasq" => Ok(Self::Dnsmasq),
            "rpz" => Ok(Self::Rpz),
            "hosts" => Ok(Self::Hosts),
            "unbound" => Ok(Self::Unbound),
            "controld" | "control-d" | "control_d" => Ok(Self::ControlD),
            "squid" | "opnsense-squid" | "squid-acl" | "squidacl" => Ok(Self::Squid),
            "squiddot" | "squid-dot" | "squid_dot" | "dstdomain" | "squid-dstdomain"
            | "squid_dstdomain" => Ok(Self::SquidDot),
            "squidguard" | "squid-guard" | "squid_guard" | "ut1" => Ok(Self::SquidGuard),
            other => Err(format!(
                "unsupported format '{other}'; expected one of: onlydomains, domains, wildcard, adblock, dnsmasq, rpz, hosts, unbound, controld, squid, squiddot, squidguard"
            )),
        }
    }
}

/// Feed representation variant cached per [`OutputFormat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FeedVariant {
    /// Default blocklist output (`list.<ext>`), with optional leading dot for Squid ACLs.
    List {
        /// Whether Squid ACL entries are prefixed with `.`.
        leading_dot: bool,
    },
    /// Degraded standalone output (`?mode=standalone`) for `onlydomains` and `wildcard`.
    Standalone,
    /// Companion allowlist exceptions (`exceptions.txt`) for `onlydomains` and `wildcard`.
    Exceptions,
}

impl Default for FeedVariant {
    fn default() -> Self {
        Self::List { leading_dot: false }
    }
}

impl FeedVariant {
    /// Constructs a [`FeedVariant::List`] variant with the specified `leading_dot` flag.
    #[must_use]
    pub const fn list(leading_dot: bool) -> Self {
        Self::List { leading_dot }
    }
}

/// Pre-rendered payload, optional pre-compressed gzip body, `Last-Modified`, and quoted `ETag`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedFeed {
    /// Canonical format tag.
    pub format: OutputFormat,
    /// Rendered UTF-8 body, or member contents for an archive preview.
    pub body: Bytes,
    archive: Option<Bytes>,
    /// Pre-compressed gzip wire payload for HTTP `Content-Encoding: gzip` (`None` for `SquidGuard`).
    pub gzip_body: Option<Bytes>,
    /// Quoted SHA-256 `ETag` (`"<64 hex>"`).
    pub etag: String,
    /// Whole-second UTC `Last-Modified` timestamp for conditional HTTP revalidation.
    pub last_modified: time::OffsetDateTime,
    /// Number of compiled domain rules in the wire payload.
    pub domain_count: usize,
}

impl RenderedFeed {
    /// Returns the rendered UTF-8 body as a string slice.
    #[must_use]
    pub fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or("")
    }

    /// Returns the uncompressed wire payload, or archive bytes for `SquidGuard`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.archive.as_deref().unwrap_or(&self.body)
    }

    pub(crate) fn response_body(&self) -> Bytes {
        self.archive.clone().unwrap_or_else(|| self.body.clone())
    }
}

/// Parameters controlling metadata headers and SOA serial on rendered feeds.
#[derive(Clone, Debug)]
pub struct RenderMetadata<'a> {
    /// Endpoint identifier used to scope HTTP cache validators.
    pub endpoint_id: Uuid,
    /// Human-readable endpoint name.
    pub endpoint_name: &'a str,
    /// Whether to prepend native-syntax metadata comments.
    pub include_header_comments: bool,
    /// Deterministic SOA serial derived from compilation timestamp.
    pub serial: u32,
    /// Deterministic RFC 3339 UTC generation timestamp string.
    pub generated_iso: &'a str,
}

impl RenderMetadata<'_> {
    pub(crate) fn parsed_last_modified(&self) -> time::OffsetDateTime {
        crate::timestamps::parse_rfc3339(self.generated_iso).map_or(
            time::OffsetDateTime::UNIX_EPOCH,
            |prim| {
                prim.assume_utc()
                    .replace_nanosecond(0)
                    .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
            },
        )
    }
}

/// An exclusion beneath a retained recursive block rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExclusionRule {
    /// Canonical domain to bypass.
    pub domain: String,
    /// Whether the bypass also applies to descendants in formats with separate subtree rules.
    pub match_subdomains: bool,
}

pub(crate) fn compress_gzip_bytes(bytes: &[u8]) -> io::Result<Bytes> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    Ok(Bytes::from(encoder.finish()?))
}

fn feed_etag(endpoint_id: Uuid, format: OutputFormat, variant: FeedVariant, body: &[u8]) -> String {
    feed_etag_with_categories(endpoint_id, format, variant, None, body)
}

fn feed_etag_with_categories(
    endpoint_id: Uuid,
    format: OutputFormat,
    variant: FeedVariant,
    categories: Option<&[String]>,
    body: &[u8],
) -> String {
    let mut digest = Sha256::new();
    digest.update(endpoint_id.as_bytes());
    digest.update(format.as_str().as_bytes());
    digest.update([0]);
    match variant {
        FeedVariant::List { leading_dot } => {
            if format.is_squid_acl() {
                digest.update([u8::from(leading_dot)]);
            }
        }
        FeedVariant::Standalone => digest.update([2]),
        FeedVariant::Exceptions => digest.update([3]),
    }
    if let Some(cats) = categories {
        digest.update([4]);
        for cat in cats {
            digest.update(cat.as_bytes());
            digest.update([0]);
        }
    }
    digest.update(body);
    format!("\"{}\"", hex::encode(digest.finalize()))
}

/// Renders block domains and allow exceptions in default `List` mode, then computes `ETag` and `gzip_body`.
///
/// # Errors
/// Returns an I/O error if gzip or `SquidGuard` archive encoding fails.
pub fn render_feed(
    domains: &[String],
    allow_exceptions: &[ExclusionRule],
    format: OutputFormat,
    meta: &RenderMetadata<'_>,
) -> io::Result<RenderedFeed> {
    let last_modified = meta.parsed_last_modified();
    render_feed_variant(
        domains,
        allow_exceptions,
        format,
        false,
        meta,
        last_modified,
    )
}

pub(crate) fn render_feed_variant(
    domains: &[String],
    allow_exceptions: &[ExclusionRule],
    format: OutputFormat,
    leading_dot: bool,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    match format {
        OutputFormat::Squid | OutputFormat::SquidDot => squid::render_acl(
            domains,
            allow_exceptions,
            format,
            leading_dot || format == OutputFormat::SquidDot,
            meta,
            last_modified,
        ),
        OutputFormat::SquidGuard => render_squidguard(
            std::collections::BTreeMap::from([(
                "blocklist".to_owned(),
                domains.iter().map(String::as_str),
            )]),
            allow_exceptions,
            meta,
            last_modified,
        ),
        _ => render_text(domains, allow_exceptions, format, meta, last_modified),
    }
}

pub(crate) fn render_standalone(
    plain_domains: &[String],
    allow_exceptions: &[ExclusionRule],
    format: OutputFormat,
    dedupe_subdomains_on_plain: bool,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    let unsafe_parents: HashSet<&str> = allow_exceptions
        .iter()
        .flat_map(|rule| crate::domain::strict_ancestors(&rule.domain))
        .collect();
    let safe_set: HashSet<&str> = plain_domains
        .iter()
        .map(String::as_str)
        .filter(|dom| !unsafe_parents.contains(dom))
        .collect();

    let mut domain_count = 0usize;
    let mut domains_buf =
        String::with_capacity(plain_domains.len().saturating_mul(24).saturating_add(16));
    match format {
        OutputFormat::OnlyDomains => {
            for dom in plain_domains {
                let s = dom.as_str();
                if !safe_set.contains(s) {
                    continue;
                }
                if dedupe_subdomains_on_plain
                    && crate::domain::strict_ancestors(s).any(|parent| safe_set.contains(parent))
                {
                    continue;
                }
                domains_buf.push_str(dom);
                domains_buf.push('\n');
                domain_count += 1;
            }
        }
        OutputFormat::Wildcard => {
            for dom in plain_domains {
                let s = dom.as_str();
                if unsafe_parents.contains(s) {
                    domains_buf.push_str(dom);
                    domains_buf.push('\n');
                    domain_count += 1;
                } else if !crate::domain::strict_ancestors(s)
                    .any(|parent| safe_set.contains(parent))
                {
                    domains_buf.push_str("*.");
                    domains_buf.push_str(dom);
                    domains_buf.push('\n');
                    domain_count += 1;
                }
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "standalone mode is supported only for onlydomains and wildcard",
            ));
        }
    }

    let mut body = String::with_capacity(domains_buf.len().saturating_add(256));
    write_comment_header(&mut body, "#", format, domain_count, meta);
    body.push_str(&domains_buf);
    let etag = feed_etag(
        meta.endpoint_id,
        format,
        FeedVariant::Standalone,
        body.as_bytes(),
    );
    let gzip_body = Some(compress_gzip_bytes(body.as_bytes())?);
    Ok(RenderedFeed {
        format,
        body: Bytes::from(body),
        archive: None,
        gzip_body,
        etag,
        last_modified,
        domain_count,
    })
}

pub(crate) fn render_exceptions(
    effective_exceptions: &[String],
    format: OutputFormat,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    if !format.supports_companion_or_standalone() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exceptions.txt is supported only for onlydomains and wildcard",
        ));
    }
    let domain_count = effective_exceptions.len();
    let mut body = String::with_capacity(domain_count.saturating_mul(28).saturating_add(256));
    write_comment_header(&mut body, "#", format, domain_count, meta);
    for dom in effective_exceptions {
        body.push_str(dom);
        body.push('\n');
    }
    let etag = feed_etag(
        meta.endpoint_id,
        format,
        FeedVariant::Exceptions,
        body.as_bytes(),
    );
    let gzip_body = Some(compress_gzip_bytes(body.as_bytes())?);
    Ok(RenderedFeed {
        format,
        body: Bytes::from(body),
        archive: None,
        gzip_body,
        etag,
        last_modified,
        domain_count,
    })
}

fn render_text(
    domains: &[String],
    allow_exceptions: &[ExclusionRule],
    format: OutputFormat,
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    let domain_count = domains.len();
    let body = if format == OutputFormat::ControlD {
        render_controld_json(domains, allow_exceptions, meta.endpoint_name)
    } else {
        let mut out = String::with_capacity(domain_count.saturating_mul(28).saturating_add(256));
        match format {
            OutputFormat::OnlyDomains => {
                write_comment_header(&mut out, "#", format, domain_count, meta);
                for dom in domains {
                    out.push_str(dom);
                    out.push('\n');
                }
            }
            OutputFormat::Wildcard => {
                write_comment_header(&mut out, "#", format, domain_count, meta);
                for dom in domains {
                    out.push_str("*.");
                    out.push_str(dom);
                    out.push('\n');
                }
            }
            OutputFormat::Adblock => {
                out.push_str("[Adblock Plus]\n");
                write_comment_header(&mut out, "!", format, domain_count, meta);
                for dom in domains {
                    out.push_str("||");
                    out.push_str(dom);
                    out.push_str("^\n");
                }
            }
            OutputFormat::Dnsmasq => {
                write_comment_header(&mut out, "#", format, domain_count, meta);
                for dom in domains {
                    out.push_str("local=/");
                    out.push_str(dom);
                    out.push_str("/\n");
                }
            }
            OutputFormat::Rpz => {
                return render_rpz(
                    domains,
                    domains,
                    domain_count,
                    allow_exceptions,
                    meta,
                    last_modified,
                );
            }
            OutputFormat::Hosts => {
                write_comment_header(&mut out, "#", format, domain_count, meta);
                for dom in domains {
                    out.push_str("0.0.0.0 ");
                    out.push_str(dom);
                    out.push('\n');
                }
            }
            OutputFormat::Unbound => {
                write_comment_header(&mut out, "#", format, domain_count, meta);
                for dom in domains {
                    out.push_str("local-zone: \"");
                    out.push_str(dom);
                    out.push_str(".\" always_nxdomain\n");
                }
            }
            OutputFormat::ControlD
            | OutputFormat::Squid
            | OutputFormat::SquidDot
            | OutputFormat::SquidGuard => {}
        }
        write_exceptions(&mut out, format, allow_exceptions);
        out
    };

    let etag = feed_etag(
        meta.endpoint_id,
        format,
        FeedVariant::List { leading_dot: false },
        body.as_bytes(),
    );
    let gzip_body = Some(compress_gzip_bytes(body.as_bytes())?);
    Ok(RenderedFeed {
        format,
        body: Bytes::from(body),
        archive: None,
        gzip_body,
        etag,
        last_modified,
        domain_count,
    })
}

pub(crate) fn render_rpz(
    exact: &[String],
    wildcard: &[String],
    domain_count: usize,
    exceptions: &[ExclusionRule],
    meta: &RenderMetadata<'_>,
    last_modified: time::OffsetDateTime,
) -> io::Result<RenderedFeed> {
    let format = OutputFormat::Rpz;
    let mut body = String::new();
    write_comment_header(&mut body, ";", format, domain_count, meta);
    let _ = writeln!(body, "$TTL 3600");
    let _ = writeln!(
        body,
        "@ SOA localhost. root.localhost. {} 28800 3600 259200 3600",
        meta.serial.max(1)
    );
    let _ = writeln!(body, "  NS  localhost.");
    let mut apexes = exact.iter().peekable();
    let mut subtrees = wildcard.iter().peekable();
    while let Some(domain) = match (apexes.peek(), subtrees.peek()) {
        (Some(left), Some(right)) => Some((*left).min(*right)),
        (Some(domain), None) | (None, Some(domain)) => Some(*domain),
        (None, None) => None,
    } {
        if apexes.next_if_eq(&domain).is_some() {
            let _ = writeln!(body, "{domain} CNAME .");
        }
        if subtrees.next_if_eq(&domain).is_some() {
            let _ = writeln!(body, "*.{domain} CNAME .");
        }
    }
    write_exceptions(&mut body, format, exceptions);
    let etag = feed_etag(
        meta.endpoint_id,
        format,
        FeedVariant::List { leading_dot: false },
        body.as_bytes(),
    );
    let gzip_body = Some(compress_gzip_bytes(body.as_bytes())?);
    Ok(RenderedFeed {
        format,
        body: Bytes::from(body),
        archive: None,
        gzip_body,
        etag,
        last_modified,
        domain_count,
    })
}

fn write_exceptions(out: &mut String, format: OutputFormat, exceptions: &[ExclusionRule]) {
    if !format.supports_allow_exceptions() {
        return;
    }
    for rule in exceptions {
        let dom = &rule.domain;
        match format {
            OutputFormat::Adblock => {
                let _ = writeln!(out, "@@||{dom}^");
            }
            OutputFormat::Dnsmasq => {
                let _ = writeln!(out, "server=/{dom}/#");
            }
            OutputFormat::Rpz => {
                let _ = writeln!(out, "{dom} CNAME rpz-passthru.");
                if rule.match_subdomains {
                    let _ = writeln!(out, "*.{dom} CNAME rpz-passthru.");
                }
            }
            OutputFormat::Unbound => {
                let _ = writeln!(out, "local-zone: \"{dom}.\" transparent");
            }
            OutputFormat::OnlyDomains
            | OutputFormat::Wildcard
            | OutputFormat::Hosts
            | OutputFormat::ControlD
            | OutputFormat::Squid
            | OutputFormat::SquidDot
            | OutputFormat::SquidGuard => {}
        }
    }
}

#[derive(Serialize)]
struct ControlDGroup<'a> {
    group: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<ControlDAction>,
}

#[derive(Clone, Copy, Serialize)]
struct ControlDAction {
    #[serde(rename = "do")]
    do_action: u8,
    status: u8,
}

#[derive(Serialize)]
struct ControlDRule<'a> {
    #[serde(rename = "PK")]
    pk: &'a str,
    action: ControlDAction,
}

fn render_controld_json(
    domains: &[String],
    allow_exceptions: &[ExclusionRule],
    endpoint_name: &str,
) -> String {
    let clean_name: String = endpoint_name.chars().filter(|c| !c.is_control()).collect();
    let group_label = if clean_name.trim().is_empty() {
        "simply_dns_list"
    } else {
        clean_name.trim()
    };
    encode_controld_json(domains, allow_exceptions, group_label).unwrap_or_else(|| {
        "{\"group\":{\"group\":\"simply_dns_list\",\"action\":{\"do\":0,\"status\":1}},\"rules\":[]}\n"
            .to_owned()
    })
}

fn encode_controld_json(
    domains: &[String],
    allow_exceptions: &[ExclusionRule],
    group_label: &str,
) -> Option<String> {
    let block_action = ControlDAction {
        do_action: 0,
        status: 1,
    };
    let rules = domains
        .iter()
        .map(|domain| ControlDRule {
            pk: domain,
            action: block_action,
        })
        .chain(allow_exceptions.iter().map(|rule| ControlDRule {
            pk: &rule.domain,
            action: ControlDAction {
                do_action: 1,
                status: 1,
            },
        }));
    let mut out = Vec::with_capacity(rules.size_hint().0.saturating_mul(60).saturating_add(128));
    out.extend_from_slice(b"{\"group\":");
    serde_json::to_writer(
        &mut out,
        &ControlDGroup {
            group: group_label,
            // A folder-wide action would override the individual bypass rules.
            action: allow_exceptions.is_empty().then_some(block_action),
        },
    )
    .ok()?;
    out.extend_from_slice(b",\"rules\":[");
    // Keep each rule on its own line so the line-limited endpoint preview stays bounded.
    for (index, rule) in rules.enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.push(b'\n');
        serde_json::to_writer(&mut out, &rule).ok()?;
    }
    out.extend_from_slice(b"\n]}\n");
    String::from_utf8(out).ok()
}

fn write_comment_header(
    out: &mut String,
    prefix: &str,
    format: OutputFormat,
    count: usize,
    meta: &RenderMetadata<'_>,
) {
    if !meta.include_header_comments {
        return;
    }
    let clean_name: String = meta
        .endpoint_name
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n'))
        .collect();
    let _ = writeln!(out, "{prefix} Title: simply_dns_list - {clean_name}");
    let _ = writeln!(out, "{prefix} Format: {}", format.as_str());
    let _ = writeln!(out, "{prefix} Entries: {count}");
    let _ = writeln!(out, "{prefix} Generated: {}", meta.generated_iso);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_onlydomains_default_standalone_and_companion_semantics()
    -> Result<(), Box<dyn std::error::Error>> {
        let domains = [
            "branch.example.test",
            "child.safe.example.test",
            "example.test",
            "safe.example.test",
            "sibling.branch.example.test",
        ]
        .map(str::to_owned);
        let exclusion = ExclusionRule {
            domain: "allow.branch.example.test".to_owned(),
            match_subdomains: true,
        };
        let meta = RenderMetadata {
            endpoint_id: Uuid::nil(),
            endpoint_name: "example-folder",
            include_header_comments: true,
            serial: 1,
            generated_iso: "2026-11-25T00:00:00Z",
        };
        let ts = meta.parsed_last_modified();

        let default_wild = render_feed(
            &["example.test".to_owned()],
            std::slice::from_ref(&exclusion),
            OutputFormat::Wildcard,
            &meta,
        )?;
        assert_eq!(default_wild.domain_count, 1);
        assert!(default_wild.body_str().ends_with("*.example.test\n"));

        let standalone_wild = render_standalone(
            &domains,
            std::slice::from_ref(&exclusion),
            OutputFormat::Wildcard,
            false,
            &meta,
            ts,
        )?;
        assert_eq!(standalone_wild.domain_count, 4);
        assert!(standalone_wild.body_str().contains("# Entries: 4\n"));
        assert!(standalone_wild.body_str().ends_with(concat!(
            "branch.example.test\n",
            "example.test\n",
            "*.safe.example.test\n",
            "*.sibling.branch.example.test\n",
        )));

        let standalone_plain = render_standalone(
            &domains,
            std::slice::from_ref(&exclusion),
            OutputFormat::OnlyDomains,
            true,
            &meta,
            ts,
        )?;
        assert_eq!(standalone_plain.domain_count, 2);
        assert!(
            standalone_plain
                .body_str()
                .ends_with("safe.example.test\nsibling.branch.example.test\n")
        );

        let exceptions = render_exceptions(
            &["allow.branch.example.test".to_owned()],
            OutputFormat::Wildcard,
            &meta,
            ts,
        )?;
        assert_eq!(exceptions.domain_count, 1);
        assert!(
            exceptions
                .body_str()
                .ends_with("allow.branch.example.test\n")
        );
        assert_ne!(exceptions.etag, default_wild.etag);
        assert_ne!(standalone_wild.etag, default_wild.etag);
        Ok(())
    }

    #[test]
    fn renders_exceptions_without_reimporting_them_as_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        let domains = ["example.com".to_owned()];
        let exceptions = [
            ExclusionRule {
                domain: "exact.example.com".to_owned(),
                match_subdomains: false,
            },
            ExclusionRule {
                domain: "login.example.com".to_owned(),
                match_subdomains: true,
            },
        ];
        let meta = RenderMetadata {
            endpoint_id: Uuid::nil(),
            endpoint_name: "example-folder",
            include_header_comments: false,
            serial: 1,
            generated_iso: "2026-11-25T00:00:00Z",
        };
        for format in OutputFormat::ALL {
            let rendered = render_feed(&domains, &exceptions, format, &meta)?;
            let baseline = render_feed(&domains, &[], format, &meta)?;
            let rescopes = format.is_squid_family();
            assert_eq!(rendered.domain_count, usize::from(!rescopes));
            assert_eq!(
                rendered.gzip_body.is_some(),
                format != OutputFormat::SquidGuard
            );
            assert_eq!(
                rendered.etag != baseline.etag,
                format.supports_allow_exceptions() || rescopes
            );
            assert_eq!(rendered, render_feed(&domains, &exceptions, format, &meta)?);
            let parsed = crate::parsers::parse_feed(
                rendered.body_str(),
                crate::parsers::ParserMode::Auto,
                None,
            )?;
            assert_eq!(
                parsed.total_count(),
                match format {
                    OutputFormat::Rpz => 2,
                    _ if rescopes => 0,
                    _ => 1,
                }
            );
            assert_eq!(
                parsed.skipped_count,
                match format {
                    OutputFormat::Rpz => 3,
                    OutputFormat::Adblock
                    | OutputFormat::Dnsmasq
                    | OutputFormat::Unbound
                    | OutputFormat::ControlD => 2,
                    _ => 0,
                }
            );
        }

        let abp = render_feed(&domains, &exceptions, OutputFormat::Adblock, &meta)?;
        assert!(
            abp.body_str()
                .ends_with("@@||exact.example.com^\n@@||login.example.com^\n")
        );

        let rpz = render_feed(&domains, &exceptions, OutputFormat::Rpz, &meta)?;
        assert!(rpz.body_str().ends_with(concat!(
            "exact.example.com CNAME rpz-passthru.\n",
            "login.example.com CNAME rpz-passthru.\n",
            "*.login.example.com CNAME rpz-passthru.\n",
        )));
        let controld = render_feed(&domains, &exceptions, OutputFormat::ControlD, &meta)?;
        let document: serde_json::Value = serde_json::from_str(controld.body_str())?;
        assert_eq!(document["rules"][0]["PK"], "example.com");
        assert_eq!(document["rules"][1]["PK"], "exact.example.com");
        assert_eq!(document["rules"][1]["action"]["do"], 1);
        Ok(())
    }

    #[test]
    fn renders_dns_formats_with_deterministic_etags_and_controld_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        let domains = vec!["ads.example.com".to_owned(), "track.example.org".to_owned()];
        let meta_comments = RenderMetadata {
            endpoint_id: Uuid::nil(),
            endpoint_name: "opnsense-main",
            include_header_comments: true,
            serial: 202_611_240,
            generated_iso: "2026-11-24T22:00:00Z",
        };
        let meta_bare = RenderMetadata {
            include_header_comments: false,
            ..meta_comments.clone()
        };

        assert_eq!(OutputFormat::ALL.len(), 11);
        assert_eq!(
            OutputFormat::from_str("domains")?,
            OutputFormat::OnlyDomains
        );
        for alias in ["controld", "control-d", "control_d", "CONTROLD"] {
            assert_eq!(OutputFormat::from_str(alias)?, OutputFormat::ControlD);
        }
        assert!(OutputFormat::ControlD.blocks_subdomains_recursively());
        assert_eq!(
            OutputFormat::ControlD.content_type(),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            OutputFormat::OnlyDomains.content_type(),
            "text/plain; charset=utf-8"
        );

        let bare_domains = render_feed(&domains, &[], OutputFormat::OnlyDomains, &meta_bare)?;
        assert_eq!(
            bare_domains.body_str(),
            "ads.example.com\ntrack.example.org\n"
        );
        let bare_domains_again = render_feed(&domains, &[], OutputFormat::OnlyDomains, &meta_bare)?;
        assert_eq!(bare_domains.etag, bare_domains_again.etag);

        let wild = render_feed(&domains, &[], OutputFormat::Wildcard, &meta_bare)?;
        assert_eq!(wild.body_str(), "*.ads.example.com\n*.track.example.org\n");

        let abp = render_feed(&domains, &[], OutputFormat::Adblock, &meta_comments)?;
        assert!(abp.body_str().starts_with("[Adblock Plus]\n! Title:"));
        assert!(
            abp.body_str()
                .contains("\n||ads.example.com^\n||track.example.org^\n")
        );

        let dnsmasq = render_feed(&domains, &[], OutputFormat::Dnsmasq, &meta_bare)?;
        assert_eq!(
            dnsmasq.body_str(),
            "local=/ads.example.com/\nlocal=/track.example.org/\n"
        );

        let rpz = render_feed(&domains, &[], OutputFormat::Rpz, &meta_comments)?;
        assert!(rpz.body_str().starts_with("; Title:"));
        assert!(
            rpz.body_str()
                .contains("$TTL 3600\n@ SOA localhost. root.localhost. 202611240")
        );
        assert!(
            rpz.body_str()
                .contains("ads.example.com CNAME .\n*.ads.example.com CNAME .\n")
        );

        let hosts = render_feed(&domains, &[], OutputFormat::Hosts, &meta_bare)?;
        assert_eq!(
            hosts.body_str(),
            "0.0.0.0 ads.example.com\n0.0.0.0 track.example.org\n"
        );

        let unbound = render_feed(&domains, &[], OutputFormat::Unbound, &meta_bare)?;
        assert_eq!(
            unbound.body_str(),
            "local-zone: \"ads.example.com.\" always_nxdomain\nlocal-zone: \"track.example.org.\" always_nxdomain\n"
        );

        let controld = render_feed(&domains, &[], OutputFormat::ControlD, &meta_comments)?;
        assert!(!controld.body_str().trim_start().starts_with('#'));
        assert!(!controld.body_str().trim_start().starts_with(';'));
        assert_eq!(controld.body_str().lines().count(), domains.len() + 2);
        assert_eq!(
            controld.body_str().lines().nth(1),
            Some(r#"{"PK":"ads.example.com","action":{"do":0,"status":1}},"#)
        );
        let json_val: serde_json::Value = serde_json::from_str(controld.body_str())?;
        assert_eq!(json_val["group"]["group"], "opnsense-main");
        assert_eq!(json_val["group"]["action"]["do"], 0);
        assert_eq!(json_val["group"]["action"]["status"], 1);
        assert_eq!(json_val["rules"][0]["PK"], "ads.example.com");
        assert_eq!(json_val["rules"][1]["PK"], "track.example.org");

        let roundtrip = crate::parsers::parse_feed(
            controld.body_str(),
            crate::parsers::ParserMode::Auto,
            None,
        )?;
        assert_eq!(roundtrip.detected_format, "CONTROLD");
        assert_eq!(roundtrip.exact_count, 0);
        assert_eq!(roundtrip.skipped_count, 0);
        assert_eq!(
            roundtrip.wildcard_domains.into_iter().collect::<Vec<_>>(),
            domains
        );
        Ok(())
    }
}
