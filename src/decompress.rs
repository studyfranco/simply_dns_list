//! Bounded streaming decompression (`.gz`, `.bz2`, `.zip`, plain text) and gzip snapshot codec.

use std::collections::BTreeSet;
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
    let mut canonical = String::new();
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
            let len = canonical.len() + prefix.len() + domain.len() + 1;
            if u64::try_from(len).unwrap_or(u64::MAX) > limit_bytes {
                return Err(DecompressError::TooLarge {
                    flag: StreamFlag::DecompressedTooLarge,
                    limit_bytes,
                });
            }
            canonical.push_str(prefix);
            canonical.push_str(domain);
            canonical.push('\n');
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

pub(crate) fn decode_snapshot_gzip(
    gzip_bytes: &[u8],
    max_bytes: u64,
    expected_digest: Option<&str>,
) -> Result<DecodedSnapshot, DecompressError> {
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
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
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
    Ok((exact, wildcard, rpz))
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
}
