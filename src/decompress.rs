//! Bounded streaming decompression (`.gz`, `.bz2`, `.zip`, plain text) and gzip snapshot codec.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;

use crate::crypto::sha256_hex;
use crate::domain::RpzRules;
use crate::stream_analyzer::{StreamAnalyzer, StreamFlag, inspect_payload_bytes};

/// Maximum number of entries permitted in a single `.zip` feed archive.
pub const MAX_ZIP_ENTRIES: usize = 64;

/// Decompression, stream-classification, and payload-ceiling failure modes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecompressError {
    /// Deterministic header, binary, nested-archive, markup, or ZIP security rejection.
    #[error("{flag} {reason}")]
    Flagged {
        /// Deterministic `[FLAG:<CODE>]` classification code.
        flag: StreamFlag,
        /// Human-readable diagnostic explanation.
        reason: String,
    },
    /// Archive contained zero non-directory entries.
    #[error("[FLAG:EMPTY_ARCHIVE] archive contains no files")]
    EmptyArchive,
    /// Corrupt or truncated archive payload (`CRC32`, `ISIZE`, deflate/bzip2/ZIP framing).
    #[error("[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE] failed to read compressed payload: {0}")]
    CorruptStream(String),
    /// Transient HTTP response body read error (eligible for bounded fetch retry).
    #[error("failed to read HTTP response body: {0}")]
    TransportRead(String),
    /// Gzip compression failed while encoding an internal snapshot.
    #[error("failed to encode snapshot gzip: {0}")]
    EncodeSnapshot(String),
    /// Decompressed, streamed, or `.zip` output exceeded `MAX_DECOMPRESSED_BYTES`.
    #[error("{flag} payload exceeds {limit_bytes}-byte MAX_DECOMPRESSED_BYTES ceiling")]
    TooLarge {
        /// Specific size-ceiling classification (`STREAM_TOO_LARGE`, `DECOMPRESSED_TOO_LARGE`, or `ZIP_BOMB_SIZE`).
        flag: StreamFlag,
        /// Configured byte ceiling exceeded.
        limit_bytes: u64,
    },
}

impl DecompressError {
    /// Returns the deterministic [`StreamFlag`] associated with this error, if any.
    #[must_use]
    pub const fn flag(&self) -> Option<StreamFlag> {
        match self {
            Self::Flagged { flag, .. } | Self::TooLarge { flag, .. } => Some(*flag),
            Self::EmptyArchive => Some(StreamFlag::EmptyArchive),
            Self::CorruptStream(_) => Some(StreamFlag::CorruptOrTruncatedArchive),
            Self::TransportRead(_) | Self::EncodeSnapshot(_) => None,
        }
    }

    /// Returns `true` only when a failure represents a transient HTTP body transport cut eligible
    /// for bounded retry (`fetch_remote_bytes`), never for deterministic `[FLAG:...]` rejections.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::TransportRead(_))
    }
}

/// Reads an HTTP response body chunk-by-chunk, aborting before buffering more than `max_bytes`.
///
/// # Errors
/// Returns [`DecompressError::TooLarge`] when `max_bytes` is exceeded or
/// [`DecompressError::TransportRead`] on HTTP body I/O failure.
pub async fn read_capped_body(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, DecompressError> {
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| DecompressError::TransportRead(err.without_url().to_string()))?
    {
        let buf_u64 = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let chunk_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        if buf_u64.saturating_add(chunk_u64) > max_bytes {
            return Err(DecompressError::TooLarge {
                flag: StreamFlag::StreamTooLarge,
                limit_bytes: max_bytes,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Rejects unwanted binary, executable, media, database, nested-archive, or `NUL`-containing
/// payloads before UTF-8 decoding or feed parsing.
///
/// # Errors
/// Returns [`DecompressError::Flagged`] if `bytes` matches any forbidden signature or contains `NUL` bytes.
pub fn reject_unwanted_binary(bytes: &[u8]) -> Result<(), DecompressError> {
    inspect_payload_bytes(bytes)
}

pub(crate) fn is_tar_documentation(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let stem = name.split_once('.').map_or(name.as_str(), |(stem, _)| stem);
    matches!(
        stem,
        "usage" | "readme" | "license" | "copyright" | "categories"
    ) || name
        .rsplit_once('.')
        .is_some_and(|(_, ext)| matches!(ext, "pdf" | "doc" | "docx"))
}

/// Detects compressed streams and ZIP or TAR archives and decompresses `bytes` with strict streaming
/// enforcement of `max_decompressed_bytes` and `[FLAG:...]` classification.
///
/// # Errors
/// Returns [`DecompressError`] if an archive is corrupt, empty, nested/binary, HTML/markup, or
/// expands past `max_decompressed_bytes`.
pub fn decompress_payload(
    bytes: &[u8],
    max_decompressed_bytes: u64,
) -> Result<Vec<u8>, DecompressError> {
    let mut analyzer = StreamAnalyzer::new(max_decompressed_bytes);
    analyzer.feed_chunk(bytes)?;
    Ok(analyzer.finish()?.into_combined_bytes())
}

fn read_bounded_snapshot<R: Read>(
    reader: R,
    max_decompressed_bytes: u64,
) -> Result<Vec<u8>, DecompressError> {
    let mut out = Vec::new();
    reader
        .take(max_decompressed_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| DecompressError::CorruptStream(e.to_string()))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_decompressed_bytes {
        return Err(DecompressError::TooLarge {
            flag: StreamFlag::DecompressedTooLarge,
            limit_bytes: max_decompressed_bytes,
        });
    }
    Ok(out)
}

#[derive(Clone, Copy)]
pub(crate) enum WideBom {
    Utf16(bool),
    Utf32(bool),
}

pub(crate) fn wide_bom(bytes: &[u8]) -> Option<WideBom> {
    match bytes {
        [0xff, 0xfe, 0, 0, ..] => Some(WideBom::Utf32(true)),
        [0, 0, 0xfe, 0xff, ..] => Some(WideBom::Utf32(false)),
        [0xff, 0xfe, ..] => Some(WideBom::Utf16(true)),
        [0xfe, 0xff, ..] => Some(WideBom::Utf16(false)),
        _ => None,
    }
}

pub(crate) fn utf16_chars(bytes: &[u8], little: bool) -> impl Iterator<Item = Option<char>> {
    char::decode_utf16(bytes.as_chunks::<2>().0.iter().map(move |word| {
        if little {
            u16::from_le_bytes(*word)
        } else {
            u16::from_be_bytes(*word)
        }
    }))
    .map(Result::ok)
}

pub(crate) fn utf32_chars(bytes: &[u8], little: bool) -> impl Iterator<Item = Option<char>> {
    bytes.as_chunks::<4>().0.iter().map(move |word| {
        char::from_u32(if little {
            u32::from_le_bytes(*word)
        } else {
            u32::from_be_bytes(*word)
        })
    })
}

pub(crate) fn valid_wide_text(bytes: &[u8], bom: WideBom) -> bool {
    checked_wide_text_prefix(bytes, bom, 0) == Some(bytes.len())
}

// During streaming, retain partial code units and a trailing UTF-16 high surrogate.
pub(crate) fn checked_wide_text_prefix(
    bytes: &[u8],
    bom: WideBom,
    checked: usize,
) -> Option<usize> {
    let is_text = |ch: Option<char>| {
        ch.is_some_and(|ch: char| !ch.is_control() || matches!(ch, '\t' | '\r' | '\n'))
    };
    match bom {
        WideBom::Utf16(little) => {
            let start = checked.max(2);
            let mut end = bytes.len() & !1;
            if end > start {
                let unit = [bytes[end - 2], bytes[end - 1]];
                let last = if little {
                    u16::from_le_bytes(unit)
                } else {
                    u16::from_be_bytes(unit)
                };
                if (0xd800..=0xdbff).contains(&last) {
                    end -= 2;
                }
            }
            utf16_chars(bytes.get(start..end)?, little)
                .all(is_text)
                .then_some(end)
        }
        WideBom::Utf32(little) => {
            let end = bytes.len() & !3;
            utf32_chars(bytes.get(checked.max(4)..end)?, little)
                .all(is_text)
                .then_some(end)
        }
    }
}

/// Decodes UTF-8 or BOM-marked UTF-16/UTF-32, replacing malformed code units.
#[must_use]
pub fn decode_text_lossy(bytes: &[u8]) -> String {
    let decode = |ch: Option<char>| ch.unwrap_or(char::REPLACEMENT_CHARACTER);
    match wide_bom(bytes) {
        Some(WideBom::Utf16(little)) => utf16_chars(&bytes[2..], little).map(decode).collect(),
        Some(WideBom::Utf32(little)) => utf32_chars(&bytes[4..], little).map(decode).collect(),
        None => String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes))
            .into_owned(),
    }
}

/// Encodes canonical `exact` and `wildcard` domain sets into a gzipped blob (`*.domain\n` for
/// wildcards, `domain\n` for exact) along with the uncompressed SHA-256 hex digest.
///
/// # Errors
/// Returns [`DecompressError::EncodeSnapshot`] if gzip encoding fails.
pub fn compress_snapshot_gzip(
    exact: &BTreeSet<String>,
    wildcard: &BTreeSet<String>,
) -> Result<(Vec<u8>, String), DecompressError> {
    let canonical = canonical_snapshot(exact, wildcard, &RpzRules::default(), u64::MAX)?;
    let digest = sha256_hex(canonical.as_bytes());
    Ok((gzip_canonical(&canonical)?, digest))
}

pub(crate) fn canonical_snapshot(
    exact: &BTreeSet<String>,
    wildcard: &BTreeSet<String>,
    rpz: &RpzRules,
    limit_bytes: u64,
) -> Result<String, DecompressError> {
    canonical_snapshot_with_categories(exact, wildcard, rpz, &BTreeMap::new(), limit_bytes)
}

fn is_valid_category_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn append_index_range(out: &mut String, start: usize, end: usize) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

fn encode_index_ranges(indices: &[usize]) -> String {
    let mut out = String::new();
    let mut iter = indices.iter().copied();
    let Some(mut start) = iter.next() else {
        return out;
    };
    let mut end = start;
    for idx in iter {
        if idx == end + 1 {
            end = idx;
        } else {
            append_index_range(&mut out, start, end);
            start = idx;
            end = idx;
        }
    }
    append_index_range(&mut out, start, end);
    out
}

fn decode_index_ranges(
    ranges: &str,
    base_domains: &[&str],
) -> Result<Vec<String>, DecompressError> {
    if ranges.is_empty() {
        return Err(DecompressError::CorruptStream(
            "empty @catidx range list".to_owned(),
        ));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for token in ranges.split(',') {
        let (start, end) = if let Some((s, e)) = token.split_once('-') {
            let start = s.parse::<usize>().map_err(|_| {
                DecompressError::CorruptStream("invalid @catidx range start".to_owned())
            })?;
            let end = e.parse::<usize>().map_err(|_| {
                DecompressError::CorruptStream("invalid @catidx range end".to_owned())
            })?;
            (start, end)
        } else {
            let idx = token
                .parse::<usize>()
                .map_err(|_| DecompressError::CorruptStream("invalid @catidx index".to_owned()))?;
            (idx, idx)
        };
        if start > end || end >= base_domains.len() {
            return Err(DecompressError::CorruptStream(
                "@catidx index out of bounds".to_owned(),
            ));
        }
        for (idx, domain) in base_domains.iter().enumerate().take(end + 1).skip(start) {
            if seen.insert(idx) {
                out.push((*domain).to_owned());
            }
        }
    }
    Ok(out)
}

pub(crate) fn canonical_snapshot_with_categories(
    exact: &BTreeSet<String>,
    wildcard: &BTreeSet<String>,
    rpz: &RpzRules,
    categories: &BTreeMap<String, BTreeSet<String>>,
    limit_bytes: u64,
) -> Result<String, DecompressError> {
    let mut canonical = String::new();
    let push_checked = |buf: &mut String, prefix: &str, value: &str| {
        let len = buf.len() + prefix.len() + value.len() + 1;
        if u64::try_from(len).unwrap_or(u64::MAX) > limit_bytes {
            return Err(DecompressError::TooLarge {
                flag: StreamFlag::DecompressedTooLarge,
                limit_bytes,
            });
        }
        buf.push_str(prefix);
        buf.push_str(value);
        buf.push('\n');
        Ok(())
    };
    let mut domain_to_idx: HashMap<&str, usize> = if categories.len() >= 2 {
        HashMap::with_capacity(wildcard.len() + exact.len())
    } else {
        HashMap::new()
    };
    let mut next_idx = 0usize;
    for (domains, native, default_prefix, native_prefix) in [
        (wildcard, &rpz.wildcard, "*.", "+"),
        (exact, &rpz.exact, "", "="),
    ] {
        for domain in domains {
            let prefix = if native.contains(domain) {
                native_prefix
            } else {
                default_prefix
            };
            push_checked(&mut canonical, prefix, domain)?;
            if categories.len() >= 2 {
                domain_to_idx.entry(domain.as_str()).or_insert(next_idx);
                next_idx += 1;
            }
        }
    }
    if categories.len() >= 2 {
        for (cat_slug, domains) in categories {
            if domains.is_empty() {
                continue;
            }
            let mut indices: Vec<usize> = domains
                .iter()
                .filter_map(|domain| domain_to_idx.get(domain.as_str()).copied())
                .collect();
            if indices.is_empty() {
                continue;
            }
            indices.sort_unstable();
            indices.dedup();
            let encoded = format!("{cat_slug}={}", encode_index_ranges(&indices));
            push_checked(&mut canonical, "@catidx:", &encoded)?;
        }
    }
    Ok(canonical)
}

pub(crate) fn gzip_canonical(canonical: &str) -> Result<Vec<u8>, DecompressError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(canonical.as_bytes())
        .map_err(|e| DecompressError::EncodeSnapshot(e.to_string()))?;
    encoder
        .finish()
        .map_err(|e| DecompressError::EncodeSnapshot(e.to_string()))
}

/// Decodes a gzipped snapshot written by [`compress_snapshot_gzip`] back into `(exact, wildcard)`.
///
/// # Errors
/// Returns [`DecompressError`] if gzip decompression fails or exceeds `max_bytes`.
pub fn decompress_snapshot_gzip(
    gzip_bytes: &[u8],
    max_bytes: u64,
) -> Result<(Vec<String>, Vec<String>), DecompressError> {
    let (exact, wildcard, _) = decode_snapshot_gzip(gzip_bytes, max_bytes, None)?;
    Ok((exact, wildcard))
}

pub(crate) type DecodedSnapshot = (Vec<String>, Vec<String>, RpzRules);
pub(crate) type SnapshotCategories = BTreeMap<String, Vec<String>>;
pub(crate) type DecodedSnapshotWithCategories =
    (Vec<String>, Vec<String>, RpzRules, SnapshotCategories);

pub(crate) fn decode_snapshot_gzip(
    gzip_bytes: &[u8],
    max_bytes: u64,
    expected_digest: Option<&str>,
) -> Result<DecodedSnapshot, DecompressError> {
    let (exact, wildcard, rpz, _) =
        decode_snapshot_gzip_with_categories(gzip_bytes, max_bytes, expected_digest)?;
    Ok((exact, wildcard, rpz))
}

pub(crate) fn decode_snapshot_gzip_with_categories(
    gzip_bytes: &[u8],
    max_bytes: u64,
    expected_digest: Option<&str>,
) -> Result<DecodedSnapshotWithCategories, DecompressError> {
    if gzip_bytes.is_empty() {
        return Err(DecompressError::CorruptStream(
            "missing snapshot gzip stream".to_owned(),
        ));
    }
    let raw = read_bounded_snapshot(MultiGzDecoder::new(gzip_bytes), max_bytes)?;
    if expected_digest.is_some_and(|digest| digest != sha256_hex(&raw)) {
        return Err(DecompressError::CorruptStream(
            "snapshot SHA-256 mismatch".to_owned(),
        ));
    }
    let text =
        std::str::from_utf8(&raw).map_err(|err| DecompressError::CorruptStream(err.to_string()))?;
    let mut exact = Vec::new();
    let mut wildcard = Vec::new();
    let mut rpz = RpzRules::default();
    let mut categories: SnapshotCategories = BTreeMap::new();
    let mut deferred_cat_indices: Vec<(&str, &str)> = Vec::new();
    let mut in_legacy_cat_section = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("@catidx:") {
            in_legacy_cat_section = false;
            let (slug, ranges) = rest.split_once('=').ok_or_else(|| {
                DecompressError::CorruptStream("malformed @catidx line: missing '='".to_owned())
            })?;
            if !is_valid_category_slug(slug) {
                return Err(DecompressError::CorruptStream(format!(
                    "invalid category slug in @catidx: '{slug}'"
                )));
            }
            deferred_cat_indices.push((slug, ranges));
            continue;
        }
        if let Some(cat_slug) = line.strip_prefix("@cat:") {
            let trimmed = cat_slug.trim();
            if !is_valid_category_slug(trimmed) {
                return Err(DecompressError::CorruptStream(format!(
                    "invalid category slug in @cat: '{trimmed}'"
                )));
            }
            in_legacy_cat_section = true;
            continue;
        }
        if in_legacy_cat_section {
            continue;
        }
        if let Some(domain) = line.strip_prefix('=') {
            rpz.exact.insert(domain.to_owned());
            exact.push(domain.to_owned());
        } else if let Some(domain) = line.strip_prefix('+') {
            rpz.wildcard.insert(domain.to_owned());
            wildcard.push(domain.to_owned());
        } else if let Some(domain) = line.strip_prefix("*.") {
            wildcard.push(domain.to_owned());
        } else {
            exact.push(line.to_owned());
        }
    }
    if !deferred_cat_indices.is_empty() {
        let base_domains: Vec<&str> = wildcard
            .iter()
            .chain(exact.iter())
            .map(String::as_str)
            .collect();
        for (slug, ranges) in deferred_cat_indices {
            let domains = decode_index_ranges(ranges, &base_domains)?;
            categories
                .entry(slug.to_owned())
                .or_default()
                .extend(domains);
        }
    }
    Ok((exact, wildcard, rpz, categories))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bzip2::write::BzEncoder;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn decompresses_gzip_bzip2_and_zip_and_rejects_bombs() -> TestResult {
        let payload = b"ads.example.com\ntracker.example.org\n";

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(payload)?;
        let gz_bytes = gz.finish()?;
        assert_eq!(decompress_payload(&gz_bytes, 1024)?, payload.to_vec());
        assert_eq!(
            decompress_payload(&gz_bytes, 10),
            Err(DecompressError::TooLarge {
                flag: StreamFlag::DecompressedTooLarge,
                limit_bytes: 10,
            })
        );

        let mut bz = BzEncoder::new(Vec::new(), bzip2::Compression::default());
        bz.write_all(payload)?;
        let bz_bytes = bz.finish()?;
        assert_eq!(decompress_payload(&bz_bytes, 1024)?, payload.to_vec());
        assert_eq!(
            decompress_payload(&bz_bytes, 10),
            Err(DecompressError::TooLarge {
                flag: StreamFlag::DecompressedTooLarge,
                limit_bytes: 10,
            })
        );

        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip_writer = zip::ZipWriter::new(&mut cursor);
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zip_writer.start_file("part1.txt", opts)?;
            zip_writer.write_all(b"a.example.com")?;
            zip_writer.start_file("part2.txt", opts)?;
            zip_writer.write_all(b"b.example.org")?;
            zip_writer.finish()?;
        }
        let zip_bytes = cursor.into_inner();
        assert_eq!(
            decompress_payload(&zip_bytes, 1024)?,
            b"a.example.com\nb.example.org".to_vec()
        );
        assert_eq!(
            decompress_payload(&zip_bytes, 26),
            Err(DecompressError::TooLarge {
                flag: StreamFlag::ZipBombSize,
                limit_bytes: 26,
            })
        );
        assert_eq!(
            decompress_payload(&zip_bytes, 27)?,
            b"a.example.com\nb.example.org".to_vec()
        );

        for (format, archive) in [("gzip", gz_bytes), ("bzip2", bz_bytes), ("zip", zip_bytes)] {
            let prefix = &archive[..archive.len() * 55 / 100];
            let err = decompress_payload(prefix, 1024).expect_err("truncated archive");
            assert_eq!(
                err.flag(),
                Some(StreamFlag::CorruptOrTruncatedArchive),
                "{format} must reject a truncated archive with CORRUPT_OR_TRUNCATED_ARCHIVE"
            );
        }
        Ok(())
    }

    #[test]
    fn snapshot_codec_round_trips_exact_and_wildcard() -> TestResult {
        let exact = BTreeSet::from(["ads.example.com".to_owned(), "bad.example.net".to_owned()]);
        let wildcard = BTreeSet::from(["wild.example.org".to_owned()]);
        let (gz, sha) = compress_snapshot_gzip(&exact, &wildcard)?;
        assert_eq!(sha.len(), 64);
        let (dec_exact, dec_wild) = decompress_snapshot_gzip(&gz, 4096)?;
        assert_eq!(dec_exact, vec!["ads.example.com", "bad.example.net"]);
        assert_eq!(dec_wild, vec!["wild.example.org"]);
        Ok(())
    }

    #[test]
    fn rejects_many_entry_and_nested_zip_bombs() -> TestResult {
        let opts: zip::write::FileOptions<'_, '_, ()> =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let mut many_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut many_cursor);
            for i in 0..=MAX_ZIP_ENTRIES {
                zw.start_file(format!("f{i}.txt"), opts)?;
                zw.write_all(b"a.example.com\n")?;
            }
            zw.finish()?;
        }
        let many_err = decompress_payload(&many_cursor.into_inner(), 1024 * 1024)
            .expect_err("many entries must fail");
        assert_eq!(many_err.flag(), Some(StreamFlag::ZipTooManyEntries));

        let mut inner_zip = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut inner_zip);
            zw.start_file("inner.txt", opts)?;
            zw.write_all(b"nested-leak.example.com\n")?;
            zw.finish()?;
        }
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(b"gz-nested.example.com\n")?;
        let inner_gz = gz_enc.finish()?;

        for (name, nested) in [
            ("inner.zip", inner_zip.into_inner()),
            ("inner.gz", inner_gz),
        ] {
            let mut outer = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut outer);
                zw.start_file(name, opts)?;
                zw.write_all(&nested)?;
                zw.finish()?;
            }
            let err =
                decompress_payload(&outer.into_inner(), 1024 * 1024).expect_err("nested archive");
            assert_eq!(
                err.flag(),
                Some(StreamFlag::NestedArchive),
                "nested {name} must be flagged as NESTED_ARCHIVE"
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_binary_magic_signatures_and_nul_bytes_while_allowing_latin1_comments() {
        let mut tar_blob = vec![b' '; 512];
        tar_blob[257..263].copy_from_slice(b"ustar\0");
        tar_blob[..20].copy_from_slice(b"tar-leak.example.com");

        let binary_samples: [(&str, Vec<u8>, StreamFlag); 15] = [
            (
                "pdf",
                b"%PDF-1.7\n1 0 obj\n(pdf-leak.example.com)\n".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "png",
                b"\x89PNG\r\n\x1a\npng-leak.example.org".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "jpeg",
                b"\xff\xd8\xff\xe0jpeg-leak.example.net".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "gif87a",
                b"GIF87agif-leak.example.com".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "gif89a",
                b"GIF89agif-leak.example.org".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "elf",
                b"\x7fELFlibc.so.6\nelf-leak.example.net\n".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "pe_mz",
                b"MZ\x90\x00pe-leak.example.com".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "wasm",
                b"\x00asm\x01\x00\x00\x00wasm-leak.example.org".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "sqlite",
                b"SQLite format 3\x00sqlite-leak.example.net".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
            (
                "7z",
                b"7z\xbc\xaf\x27\x1c7z-leak.example.com".to_vec(),
                StreamFlag::NestedArchive,
            ),
            (
                "rar",
                b"Rar!\x1a\x07\x00rar-leak.example.org".to_vec(),
                StreamFlag::NestedArchive,
            ),
            (
                "xz",
                b"\xfd7zXZ\x00xz-leak.example.net".to_vec(),
                StreamFlag::NestedArchive,
            ),
            (
                "zstd",
                b"\x28\xb5\x2f\xfdzstd-leak.example.com".to_vec(),
                StreamFlag::NestedArchive,
            ),
            ("tar", tar_blob, StreamFlag::CorruptOrTruncatedArchive),
            (
                "nul_only",
                b"ns.example.com\x00hidden.example.org\n".to_vec(),
                StreamFlag::UnwantedBinary,
            ),
        ];

        for (label, payload, expected_flag) in binary_samples {
            let err = decompress_payload(&payload, 1024 * 1024).expect_err("binary rejected");
            assert_eq!(
                err.flag(),
                Some(expected_flag),
                "{label} must be rejected with {expected_flag}"
            );
            assert!(err.to_string().contains(expected_flag.tag()));
        }

        let mut latin1 = Vec::new();
        latin1.extend_from_slice(b"# Comment with Latin-1 ");
        latin1.extend_from_slice(&[0xE9, 0xF1, 0xFF]);
        latin1.extend_from_slice(b"\nads.example.com\n");
        assert!(decompress_payload(&latin1, 1024).is_ok());
    }
    #[test]
    fn canonical_snapshot_size_and_rpz_scope_survive_hydration() -> TestResult {
        let domain = "apex.example.org".to_owned();
        let exact = BTreeSet::from([domain.clone()]);
        let wildcard = exact.clone();
        let rules = RpzRules {
            exact: exact.clone(),
            wildcard: wildcard.clone(),
        };
        let bytes = canonical_snapshot(&exact, &wildcard, &rules, 36)?;
        let limit = u64::try_from(bytes.len())?;
        assert_eq!(
            canonical_snapshot(&exact, &wildcard, &rules, limit - 1)
                .expect_err("too large")
                .flag(),
            Some(StreamFlag::DecompressedTooLarge)
        );
        let gzip = gzip_canonical(&bytes)?;
        let digest = sha256_hex(bytes.as_bytes());
        assert_eq!(
            decode_snapshot_gzip(&gzip, limit, Some(&digest))?,
            (vec![domain.clone()], vec![domain], rules)
        );
        Ok(())
    }

    #[test]
    fn canonical_snapshot_categories_roundtrip_and_legacy_compat() -> TestResult {
        let exact = BTreeSet::from(["ads.example.com".to_owned(), "game.example.org".to_owned()]);
        let wildcard = BTreeSet::from(["wild.example.net".to_owned()]);
        let mut categories = BTreeMap::new();
        categories.insert(
            "ads".to_owned(),
            BTreeSet::from(["ads.example.com".to_owned()]),
        );
        categories.insert(
            "game".to_owned(),
            BTreeSet::from(["game.example.org".to_owned(), "wild.example.net".to_owned()]),
        );

        let canonical = canonical_snapshot_with_categories(
            &exact,
            &wildcard,
            &RpzRules::default(),
            &categories,
            u64::MAX,
        )?;
        // Order: wildcard[0] = wild.example.net, exact[1] = ads.example.com, exact[2] = game.example.org
        assert!(canonical.contains("@catidx:ads=1\n"));
        assert!(canonical.contains("@catidx:game=0,2\n"));
        assert!(!canonical.contains("@cat:"));

        // Ensure snapshot size does not duplicate domain strings (well under 2x base size).
        let base_only = canonical_snapshot_with_categories(
            &exact,
            &wildcard,
            &RpzRules::default(),
            &BTreeMap::new(),
            u64::MAX,
        )?;
        assert!(
            canonical.len() < base_only.len() * 2,
            "compact @catidx snapshot ({}) must stay well below 2x base ({})",
            canonical.len(),
            base_only.len()
        );

        let limit = u64::try_from(canonical.len())?;
        assert_eq!(
            canonical_snapshot_with_categories(
                &exact,
                &wildcard,
                &RpzRules::default(),
                &categories,
                limit - 1,
            )
            .expect_err("limit enforced on category section")
            .flag(),
            Some(StreamFlag::DecompressedTooLarge)
        );

        let gzip = gzip_canonical(&canonical)?;
        let digest = sha256_hex(canonical.as_bytes());
        let (dec_exact, dec_wild, _, dec_cats) =
            decode_snapshot_gzip_with_categories(&gzip, limit, Some(&digest))?;
        assert_eq!(dec_exact, vec!["ads.example.com", "game.example.org"]);
        assert_eq!(dec_wild, vec!["wild.example.net"]);
        assert_eq!(
            dec_cats.get("ads").map(Vec::as_slice),
            Some(&["ads.example.com".to_owned()][..])
        );
        assert_eq!(
            dec_cats.get("game").map(Vec::as_slice),
            Some(&["wild.example.net".to_owned(), "game.example.org".to_owned()][..])
        );

        // Public helper ignores @catidx: metadata section and returns only base exact/wildcard sets.
        let (pub_exact, pub_wild) = decompress_snapshot_gzip(&gzip, limit)?;
        assert_eq!(pub_exact, vec!["ads.example.com", "game.example.org"]);
        assert_eq!(pub_wild, vec!["wild.example.net"]);

        // Legacy snapshots without @catidx: decode with empty categories.
        let (legacy_gz, legacy_digest) = compress_snapshot_gzip(&exact, &wildcard)?;
        let (leg_exact, leg_wild, _, leg_cats) =
            decode_snapshot_gzip_with_categories(&legacy_gz, 4096, Some(&legacy_digest))?;
        assert_eq!(leg_exact, vec!["ads.example.com", "game.example.org"]);
        assert_eq!(leg_wild, vec!["wild.example.net"]);
        assert!(leg_cats.is_empty());
        Ok(())
    }

    #[test]
    fn compact_catidx_avoids_duplication_and_rejects_malformed_metadata() -> TestResult {
        let mut exact = BTreeSet::new();
        let mut ads = BTreeSet::new();
        let mut tracking = BTreeSet::new();
        for i in 0..200 {
            let domain = format!("sub{i:03}.very-long-tracker-domain.example.com");
            exact.insert(domain.clone());
            if i < 120 {
                ads.insert(domain.clone());
            }
            if i >= 80 {
                tracking.insert(domain);
            }
        }
        let mut categories = BTreeMap::new();
        categories.insert("ads".to_owned(), ads);
        categories.insert("tracking".to_owned(), tracking);

        let base = canonical_snapshot_with_categories(
            &exact,
            &BTreeSet::new(),
            &RpzRules::default(),
            &BTreeMap::new(),
            u64::MAX,
        )?;
        let with_cats = canonical_snapshot_with_categories(
            &exact,
            &BTreeSet::new(),
            &RpzRules::default(),
            &categories,
            u64::MAX,
        )?;
        assert!(with_cats.len() < base.len() + 64);

        let gz = gzip_canonical(&with_cats)?;
        let (_, _, _, decoded_cats) = decode_snapshot_gzip_with_categories(&gz, u64::MAX, None)?;
        assert_eq!(decoded_cats.get("ads").map(Vec::len), Some(120));
        assert_eq!(decoded_cats.get("tracking").map(Vec::len), Some(120));

        // Reject invalid slug, out-of-bounds index, empty lines must not corrupt base/cat parsing.
        for bad in [
            "a.example\n@catidx:BAD_SLUG=0\n",
            "a.example\n@catidx:ads=0-5\n",
            "a.example\n@catidx:ads=abc\n",
            "a.example\n@cat:INVALID/SLUG\n",
            "a.example\n@catidx:ads\n",
        ] {
            let bad_gz = gzip_canonical(bad)?;
            assert!(
                decode_snapshot_gzip_with_categories(&bad_gz, 4096, None).is_err(),
                "expected error for malformed snapshot: {bad:?}"
            );
        }

        // Empty lines in legacy @cat: section must not reset state and leak category domains into base.
        let legacy_with_blank = "base.example\n@cat:ads\n\nleaked.example\n";
        let legacy_gz = gzip_canonical(legacy_with_blank)?;
        let (leg_exact, leg_wild, _, _) =
            decode_snapshot_gzip_with_categories(&legacy_gz, 4096, None)?;
        assert_eq!(leg_exact, vec!["base.example"]);
        assert_eq!(leg_wild, Vec::<String>::new());
        Ok(())
    }
}
