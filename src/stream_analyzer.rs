//! Real-time HTTP download header screening and incremental archive/stream analyzer
//! (gzip, bzip2, ZIP, TAR, and plain text) with deterministic `[FLAG:...]` classification.

use std::fmt;
use std::path::{Component, Path};

use crate::decompress::{
    DecompressError, MAX_ZIP_ENTRIES, WideBom, checked_wide_text_prefix, utf16_chars, utf32_chars,
    valid_wide_text, wide_bom,
};
use crate::parsers::html_guard::MarkupScanner;

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const BZIP2_MAGIC: [u8; 3] = *b"BZh";
const ZIP_LOCAL_HEADER_MAGIC: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
const ZIP_CENTRAL_DIR_MAGIC: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const ZIP_EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const ZIP64_LOCATOR_MAGIC: [u8; 4] = [0x50, 0x4b, 0x06, 0x07];
const ZIP_ZIP64_EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];
const ZIP_SPANNED_MAGIC: [u8; 4] = [0x50, 0x4b, 0x07, 0x08];

/// Maximum total TAR member headers (including directories and ignored documentation files)
/// accepted in a single archive, allowing multi-category UT1 tarballs while bounding floods.
pub const MAX_TAR_ENTRIES: usize = 2048;

const TAR_BLOCK: usize = 512;
const MAX_STREAM_MEMBERS: usize = 64;
const DECOMPRESS_SCRATCH_LEN: usize = 8192;
const MAX_GZ_HEADER_STR_LEN: usize = 65_535;
const ZIP_WIRE_OVERHEAD_BYTES: u64 = 65_536;
const COMPRESSED_WIRE_OVERHEAD_BYTES: u64 = 1_048_576;

const GZ_FHCRC: u8 = 1 << 1;
const GZ_FEXTRA: u8 = 1 << 2;
const GZ_FNAME: u8 = 1 << 3;
const GZ_FCOMMENT: u8 = 1 << 4;
const GZ_FRESERVED: u8 = 0xe0;

const NESTED_ARCHIVE_SIGNATURES: &[(&[u8], &str)] = &[
    (&GZIP_MAGIC, "GZIP"),
    (&BZIP2_MAGIC, "BZIP2"),
    (&ZIP_LOCAL_HEADER_MAGIC, "ZIP"),
    (&ZIP_EOCD_MAGIC, "ZIP"),
    (&ZIP_SPANNED_MAGIC, "ZIP"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"\x28\xb5\x2f\xfd", "ZSTD"),
];

const BINARY_MAGIC_SIGNATURES: &[(&[u8], &str)] = &[
    (b"%PDF-", "PDF"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"\x7fELF", "ELF"),
    (b"\x00asm", "WASM"),
    (b"SQLite format 3\x00", "SQLite"),
];

/// Deterministic security and integrity classification codes emitted on rejected streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamFlag {
    /// HTTP `Content-Length` header exceeds `MAX_DECOMPRESSED_BYTES`.
    ContentLengthTooLarge,
    /// HTTP `Content-Type` header declares an explicitly forbidden non-feed media type.
    UnwantedContentType,
    /// Raw plain-text or wire stream exceeds the byte ceiling.
    StreamTooLarge,
    /// Decompressed `.gz` or `.bz2` stream exceeds `MAX_DECOMPRESSED_BYTES`.
    DecompressedTooLarge,
    /// Executable, media, PDF, database, or `NUL`-containing binary payload detected.
    UnwantedBinary,
    /// Nested or unsupported archive container (`ZIP`/`GZIP`/`BZIP2`/`7z`/`RAR`/`XZ`/`ZSTD`/`TAR`).
    NestedArchive,
    /// HTML, XML, RSS, Atom, SVG, or anti-bot challenge markup detected instead of feed text.
    HtmlOrMarkup,
    /// Truncated stream, invalid archive framing, or `CRC32`/`ISIZE` checksum mismatch.
    CorruptOrTruncatedArchive,
    /// Encrypted `.zip` entry detected (`general purpose bit 0` or password required).
    ZipEncrypted,
    /// Unsupported `.zip` compression method (neither `0` Stored nor `8` Deflated).
    ZipUnsupportedMethod,
    /// ZIP contains a link or other non-regular entry besides a directory.
    ZipUnsupportedEntry,
    /// `.zip` archive exceeds `MAX_ZIP_ENTRIES` (`64`).
    ZipTooManyEntries,
    /// `.zip` entry filename contains path traversal (`..`), root slash, drive prefix, or control bytes.
    ZipPathTraversal,
    /// `.zip` entry declared or actual uncompressed size exceeds `MAX_DECOMPRESSED_BYTES`.
    ZipBombSize,
    /// `.zip` archive contains zero non-directory files.
    EmptyArchive,
    /// Compressed stream exceeds the member limit.
    TooManyStreamMembers,
    /// TAR contains a link, device, or unsupported metadata record.
    TarUnsupportedEntry,
}

impl StreamFlag {
    /// Bare uppercase flag identifier (e.g. `"DECOMPRESSED_TOO_LARGE"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ContentLengthTooLarge => "CONTENT_LENGTH_TOO_LARGE",
            Self::UnwantedContentType => "UNWANTED_CONTENT_TYPE",
            Self::StreamTooLarge => "STREAM_TOO_LARGE",
            Self::DecompressedTooLarge => "DECOMPRESSED_TOO_LARGE",
            Self::UnwantedBinary => "UNWANTED_BINARY",
            Self::NestedArchive => "NESTED_ARCHIVE",
            Self::HtmlOrMarkup => "HTML_OR_MARKUP",
            Self::CorruptOrTruncatedArchive => "CORRUPT_OR_TRUNCATED_ARCHIVE",
            Self::ZipEncrypted => "ZIP_ENCRYPTED",
            Self::ZipUnsupportedMethod => "ZIP_UNSUPPORTED_METHOD",
            Self::ZipUnsupportedEntry => "ZIP_UNSUPPORTED_ENTRY",
            Self::ZipTooManyEntries => "ZIP_TOO_MANY_ENTRIES",
            Self::ZipPathTraversal => "ZIP_PATH_TRAVERSAL",
            Self::ZipBombSize => "ZIP_BOMB_SIZE",
            Self::EmptyArchive => "EMPTY_ARCHIVE",
            Self::TooManyStreamMembers => "TOO_MANY_STREAM_MEMBERS",
            Self::TarUnsupportedEntry => "TAR_UNSUPPORTED_ENTRY",
        }
    }

    /// Bracketed `[FLAG:<CODE>]` tag included in diagnostic error messages.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::ContentLengthTooLarge => "[FLAG:CONTENT_LENGTH_TOO_LARGE]",
            Self::UnwantedContentType => "[FLAG:UNWANTED_CONTENT_TYPE]",
            Self::StreamTooLarge => "[FLAG:STREAM_TOO_LARGE]",
            Self::DecompressedTooLarge => "[FLAG:DECOMPRESSED_TOO_LARGE]",
            Self::UnwantedBinary => "[FLAG:UNWANTED_BINARY]",
            Self::NestedArchive => "[FLAG:NESTED_ARCHIVE]",
            Self::HtmlOrMarkup => "[FLAG:HTML_OR_MARKUP]",
            Self::CorruptOrTruncatedArchive => "[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE]",
            Self::ZipEncrypted => "[FLAG:ZIP_ENCRYPTED]",
            Self::ZipUnsupportedMethod => "[FLAG:ZIP_UNSUPPORTED_METHOD]",
            Self::ZipUnsupportedEntry => "[FLAG:ZIP_UNSUPPORTED_ENTRY]",
            Self::ZipTooManyEntries => "[FLAG:ZIP_TOO_MANY_ENTRIES]",
            Self::ZipPathTraversal => "[FLAG:ZIP_PATH_TRAVERSAL]",
            Self::ZipBombSize => "[FLAG:ZIP_BOMB_SIZE]",
            Self::EmptyArchive => "[FLAG:EMPTY_ARCHIVE]",
            Self::TooManyStreamMembers => "[FLAG:TOO_MANY_STREAM_MEMBERS]",
            Self::TarUnsupportedEntry => "[FLAG:TAR_UNSUPPORTED_ENTRY]",
        }
    }
}

impl fmt::Display for StreamFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// Top-level wire container classification inferred strictly from magic bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveKind {
    /// Uncompressed plain-text or structured JSON/CSV feed.
    Plain,
    /// RFC 1952 single- or multi-member `.gz` stream.
    Gzip,
    /// Single- or multi-stream `.bz2` payload.
    Bzip2,
    /// `.zip` archive (Stored or Deflated, with or without data descriptors).
    Zip,
    /// POSIX TAR archive, optionally wrapped in gzip or bzip2.
    Tar,
}

/// Verified decompressed output produced by [`StreamAnalyzer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyzedStream {
    /// Detected wire container type.
    pub kind: ArchiveKind,
    /// Extracted logical members (one per archive member/entry, or a single plain buffer).
    pub members: Vec<Vec<u8>>,
    pub(crate) tar_paths: Vec<String>,
}

impl AnalyzedStream {
    fn new(kind: ArchiveKind, members: Vec<Vec<u8>>) -> Self {
        Self {
            kind,
            members,
            tar_paths: Vec::new(),
        }
    }

    /// Returns the normalized TAR archive member paths extracted during streaming.
    #[must_use]
    pub fn tar_paths(&self) -> &[String] {
        &self.tar_paths
    }

    /// Joins all extracted members into a single contiguous byte vector.
    #[must_use]
    pub fn into_combined_bytes(self) -> Vec<u8> {
        match self.kind {
            ArchiveKind::Plain | ArchiveKind::Gzip | ArchiveKind::Bzip2 => {
                let total_len: usize = self.members.iter().map(Vec::len).sum();
                let mut out = Vec::with_capacity(total_len);
                for member in self.members {
                    out.extend_from_slice(&member);
                }
                out
            }
            ArchiveKind::Zip | ArchiveKind::Tar => {
                let mut combined = Vec::new();
                for member in self.members {
                    if member.is_empty() {
                        continue;
                    }
                    if !combined.is_empty() && !combined.ends_with(b"\n") {
                        combined.push(b'\n');
                    }
                    combined.extend_from_slice(&member);
                }
                combined
            }
        }
    }
}

/// Returns `true` when `media_type` (lowercase, stripped of `; charset=...` parameters) is an
/// explicitly non-feed binary, media, archive, or executable MIME type.
#[must_use]
pub fn is_forbidden_content_type(media_type: &str) -> bool {
    media_type.starts_with("image/")
        || media_type.starts_with("video/")
        || media_type.starts_with("audio/")
        || media_type.starts_with("font/")
        || matches!(
            media_type,
            "text/html"
                | "application/pdf"
                | "application/msword"
                | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                | "application/x-msdownload"
                | "application/x-executable"
                | "application/x-dosexec"
                | "application/vnd.microsoft.portable-executable"
                | "application/x-elf"
                | "application/x-sqlite3"
                | "application/x-7z-compressed"
                | "application/x-rar-compressed"
                | "application/vnd.rar"
                | "application/x-xz"
                | "application/zstd"
                | "application/x-zstd"
                | "application/wasm"
        )
}

/// Screens HTTP response headers (`Content-Type` and `Content-Length`) before reading any body
/// chunks so unwanted media types or oversized transfers abort with zero body bytes read.
///
/// # Errors
/// Returns [`DecompressError::Flagged`] with [`StreamFlag::UnwantedContentType`] or
/// [`StreamFlag::ContentLengthTooLarge`] when headers violate policy.
pub fn screen_response_headers(
    headers: &reqwest::header::HeaderMap,
    max_decompressed_bytes: u64,
) -> Result<(), DecompressError> {
    for ct_val in headers.get_all(reqwest::header::CONTENT_TYPE) {
        let Ok(ct_str) = ct_val.to_str() else {
            continue;
        };
        let media_type = ct_str
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !media_type.is_empty() && is_forbidden_content_type(&media_type) {
            return Err(DecompressError::Flagged {
                flag: StreamFlag::UnwantedContentType,
                reason: if media_type == "text/html" {
                    "rejected HTML/XML feed response (Content-Type 'text/html')".to_owned()
                } else {
                    format!("rejected non-feed Content-Type '{media_type}'")
                },
            });
        }
    }

    for cl_val in headers.get_all(reqwest::header::CONTENT_LENGTH) {
        let Ok(cl_str) = cl_val.to_str() else {
            continue;
        };
        let trimmed = cl_str.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            let exceeds = match trimmed.parse::<u64>() {
                Ok(len) => len > max_decompressed_bytes,
                Err(_) => true,
            };
            if exceeds {
                return Err(DecompressError::Flagged {
                    flag: StreamFlag::ContentLengthTooLarge,
                    reason: format!(
                        "declared Content-Length ({trimmed} bytes) exceeds {max_decompressed_bytes}-byte MAX_DECOMPRESSED_BYTES ceiling"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_leading_magic(bytes: &[u8]) -> Result<(), DecompressError> {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    for slice in [bytes, trimmed] {
        for &(magic, label) in NESTED_ARCHIVE_SIGNATURES {
            if slice.starts_with(magic) {
                return Err(DecompressError::Flagged {
                    flag: StreamFlag::NestedArchive,
                    reason: format!("rejected nested or unsupported {label} archive payload"),
                });
            }
        }
        for &(magic, label) in BINARY_MAGIC_SIGNATURES {
            if slice.starts_with(magic) {
                return Err(DecompressError::Flagged {
                    flag: StreamFlag::UnwantedBinary,
                    reason: format!("rejected binary {label} payload"),
                });
            }
        }
    }
    Ok(())
}

/// Inspects a decompressed or plain payload buffer for nested/unsupported archives, binary magic
/// signatures, `PE/MZ` headers, `TAR` headers, and binary control bytes.
///
/// # Errors
/// Returns [`DecompressError::Flagged`] with [`StreamFlag::NestedArchive`] or
/// [`StreamFlag::UnwantedBinary`] when a forbidden signature or binary control byte is present.
pub fn inspect_payload_bytes(bytes: &[u8]) -> Result<(), DecompressError> {
    check_leading_magic(bytes)?;
    if let Some(bom) = wide_bom(bytes) {
        return if valid_wide_text(bytes, bom) {
            Ok(())
        } else {
            Err(DecompressError::Flagged {
                flag: StreamFlag::UnwantedBinary,
                reason: "malformed or NUL-containing BOM-marked text".to_owned(),
            })
        };
    }
    if looks_like_tar(bytes) {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::NestedArchive,
            reason: "rejected nested or unsupported TAR archive payload".to_owned(),
        });
    }
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    for slice in [bytes, trimmed] {
        if slice.starts_with(b"MZ")
            && slice[2..]
                .iter()
                .take(256)
                .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')))
        {
            return Err(DecompressError::Flagged {
                flag: StreamFlag::UnwantedBinary,
                reason: "rejected binary PE/MZ executable payload".to_owned(),
            });
        }
    }
    if has_binary_controls(bytes) {
        return Err(binary_text_error());
    }
    Ok(())
}

#[derive(Default)]
struct TextScreen {
    checked: usize,
    markup: MarkupScanner,
}

impl TextScreen {
    const fn new() -> Self {
        Self {
            checked: 0,
            markup: MarkupScanner::new(),
        }
    }

    fn inspect(&mut self, bytes: &[u8]) -> Result<(), DecompressError> {
        if let Some(bom) = wide_bom(bytes) {
            let end =
                checked_wide_text_prefix(bytes, bom, self.checked).ok_or_else(binary_text_error)?;
            match bom {
                WideBom::Utf16(little) => self
                    .markup
                    .scan(utf16_chars(&bytes[self.checked.max(2)..end], little).flatten()),
                WideBom::Utf32(little) => self
                    .markup
                    .scan(utf32_chars(&bytes[self.checked.max(4)..end], little).flatten()),
            }
            .map_err(|_| markup_error())?;
            self.checked = end;
        } else {
            let new_bytes = &bytes[self.checked..];
            if has_binary_controls(new_bytes) {
                return Err(binary_text_error());
            }
            let mut chunks = new_bytes.utf8_chunks().peekable();
            while let Some(chunk) = chunks.next() {
                self.markup
                    .scan(chunk.valid().chars())
                    .map_err(|_| markup_error())?;
                self.checked += chunk.valid().len();
                let invalid = chunk.invalid();
                if !invalid.is_empty() {
                    // Keep a partial final code point for the next chunk.
                    if chunks.peek().is_none()
                        && std::str::from_utf8(invalid).is_err_and(|err| err.error_len().is_none())
                    {
                        break;
                    }
                    self.scan_replacement()?;
                    self.checked += invalid.len();
                }
            }
        }
        Ok(())
    }

    fn finish(mut self, bytes: &[u8]) -> Result<(), DecompressError> {
        inspect_payload_bytes(bytes)?;
        if bytes.len() < 4 {
            self.inspect(bytes)?;
        }
        if self.checked < bytes.len() {
            self.scan_replacement()?;
        }
        Ok(())
    }

    fn scan_replacement(&mut self) -> Result<(), DecompressError> {
        self.markup
            .scan([char::REPLACEMENT_CHARACTER])
            .map_err(|_| markup_error())
    }
}

fn markup_error() -> DecompressError {
    DecompressError::Flagged {
        flag: StreamFlag::HtmlOrMarkup,
        reason: "HTML/XML document or challenge page detected instead of DNS feed content"
            .to_owned(),
    }
}

/// Validates a `.zip` member filename against `NUL`/control bytes, leading `/` or `\`, Windows
/// drive prefixes (`C:`), and `..` path traversal components.
///
/// # Errors
/// Returns [`DecompressError::Flagged`] with [`StreamFlag::ZipPathTraversal`] if unsafe.
pub fn validate_zip_member_path(raw_name: &[u8]) -> Result<(), DecompressError> {
    if raw_name.is_empty() || raw_name.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipPathTraversal,
            reason: "zip entry filename is empty or contains control/NUL bytes".to_owned(),
        });
    }
    let name = String::from_utf8_lossy(raw_name);
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipPathTraversal,
            reason: format!("zip entry '{name}' starts with a root path separator"),
        });
    }
    if name.as_bytes().get(1) == Some(&b':') || name.contains(':') {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipPathTraversal,
            reason: format!("zip entry '{name}' contains a drive or colon prefix"),
        });
    }
    let normalized = name.replace('\\', "/");
    if normalized.split('/').any(|seg| seg == "..")
        || Path::new(&normalized).components().any(|comp| {
            matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipPathTraversal,
            reason: format!("zip entry '{name}' contains parent-directory traversal"),
        });
    }
    Ok(())
}

fn tar_number(bytes: &[u8]) -> Option<u64> {
    if bytes.first()? & 0x80 != 0 {
        if bytes[0] != 0x80 {
            return None;
        }
        return bytes[1..].iter().try_fold(0u64, |value, byte| {
            value.checked_mul(256)?.checked_add(u64::from(*byte))
        });
    }
    let digits = std::str::from_utf8(bytes).ok()?.trim_matches([' ', '\0']);
    u64::from_str_radix(digits, 8).ok()
}

fn tar_checksum_valid(header: &[u8]) -> bool {
    let bytes = header[..148].iter().chain(&header[156..]);
    let unsigned: u64 = bytes.clone().map(|&byte| u64::from(byte)).sum();
    let signed: i64 = bytes
        .map(|&byte| i64::from(i8::from_ne_bytes([byte])))
        .sum();
    tar_number(&header[148..156])
        .is_some_and(|sum| sum == unsigned + 8 * 32 || i64::try_from(sum) == Ok(signed + 8 * 32))
}

fn tar_magic(bytes: &[u8]) -> bool {
    bytes
        .get(257..263)
        .is_some_and(|magic| matches!(magic, b"ustar\0" | b"ustar "))
}

fn looks_like_tar(bytes: &[u8]) -> bool {
    tar_magic(bytes)
        || bytes.get(..TAR_BLOCK).is_some_and(|header| {
            header[..100].contains(&0)
                && tar_checksum_valid(header)
                && tar_number(&header[124..136]).is_some()
        })
}

fn starts_with_empty_tar_block(bytes: &[u8]) -> bool {
    bytes
        .get(..TAR_BLOCK)
        .is_some_and(|prefix| prefix.iter().all(|&byte| byte == 0))
}

fn tar_field(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or(bytes)
}

fn tar_path(header: &[u8]) -> Result<String, DecompressError> {
    let name = tar_field(&header[..100]);
    let prefix = if &header[257..263] == b"ustar\0" {
        tar_field(&header[345..500])
    } else {
        &[]
    };
    let name = checked_tar_path(name)?;
    if prefix.is_empty() {
        Ok(name)
    } else {
        let prefix = checked_tar_path(prefix)?;
        Ok(format!("{prefix}/{name}"))
    }
}

fn checked_tar_path(bytes: &[u8]) -> Result<String, DecompressError> {
    validate_zip_member_path(bytes)?;
    if bytes.len() > 1024
        || bytes
            .split(|byte| matches!(byte, b'/' | b'\\'))
            .any(|part| part.len() > 255)
    {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipPathTraversal,
            reason: "TAR entry path or component exceeds the path limit".to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(bytes).replace('\\', "/"))
}

fn pax_path(mut rest: &[u8], global: bool) -> Result<Option<String>, DecompressError> {
    let mut path = None;
    while !rest.is_empty() {
        // Each record counts its own decimal length, separating space, and final newline.
        let space = rest
            .iter()
            .position(|&byte| byte == b' ')
            .ok_or_else(tar_corrupt)?;
        let len = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|len| len.parse::<usize>().ok())
            .ok_or_else(tar_corrupt)?;
        let (record, remaining) = rest.split_at_checked(len).ok_or_else(tar_corrupt)?;
        let item = record
            .get(space + 1..)
            .and_then(|data| data.strip_suffix(b"\n"))
            .ok_or_else(tar_corrupt)?;
        let equals = item
            .iter()
            .position(|&byte| byte == b'=')
            .ok_or_else(tar_corrupt)?;
        let name = &item[..equals];
        if name == b"path" && !global && path.is_none() {
            path = Some(checked_tar_path(&item[equals + 1..])?);
        } else if matches!(name, b"path" | b"linkpath" | b"size")
            || name.starts_with(b"GNU.sparse.")
            || name.starts_with(b"SCHILY.realsize")
        {
            return Err(unsupported_tar_entry());
        }
        rest = remaining;
    }
    Ok(path)
}

fn unsupported_tar_entry() -> DecompressError {
    DecompressError::Flagged {
        flag: StreamFlag::TarUnsupportedEntry,
        reason: "TAR contains a link, special file, or unsupported metadata override".to_owned(),
    }
}

fn tar_corrupt() -> DecompressError {
    DecompressError::CorruptStream(
        "invalid TAR header, checksum, member size, or end marker".to_owned(),
    )
}

#[derive(Clone, Copy)]
enum TarEntryKind {
    File,
    Documentation,
    Directory,
    Pax,
    GlobalPax,
    LongPath,
}

struct TarMember {
    kind: TarEntryKind,
    path: String,
    remaining: u64,
    padding: usize,
    data: ArchiveText,
}

struct TarStreamDecoder {
    header: Vec<u8>,
    member: Option<TarMember>,
    padding: usize,
    zero_bytes: usize,
    count: usize,
    member_bytes: u64,
    next_path: Option<String>,
    output: AnalyzedStream,
    size_flag: StreamFlag,
}

impl TarStreamDecoder {
    fn new(size_flag: StreamFlag) -> Self {
        Self {
            header: Vec::with_capacity(TAR_BLOCK),
            member: None,
            padding: 0,
            zero_bytes: 0,
            count: 0,
            member_bytes: 0,
            next_path: None,
            output: AnalyzedStream::new(ArchiveKind::Tar, Vec::new()),
            size_flag,
        }
    }

    fn feed(&mut self, mut rest: &[u8], max_bytes: u64) -> Result<(), DecompressError> {
        while !rest.is_empty() {
            if let Some(member) = &mut self.member {
                let take = rest
                    .len()
                    .min(usize::try_from(member.remaining).unwrap_or(usize::MAX));
                let (chunk, tail) = rest.split_at(take);
                member.remaining -= u64::try_from(take).unwrap_or(u64::MAX);
                match member.kind {
                    TarEntryKind::File => member.data.push(chunk)?,
                    TarEntryKind::Documentation => {}
                    _ => member.data.buf.extend_from_slice(chunk),
                }
                if member.remaining == 0
                    && let Some(member) = self.member.take()
                {
                    self.finish_member(member)?;
                }
                rest = tail;
            } else if self.padding != 0 {
                let take = self.padding.min(rest.len());
                if rest[..take].iter().any(|&byte| byte != 0) {
                    return Err(tar_corrupt());
                }
                self.padding -= take;
                rest = &rest[take..];
            } else if self.zero_bytes != 0 {
                if rest.iter().any(|&byte| byte != 0) {
                    return Err(tar_corrupt());
                }
                self.zero_bytes = self.zero_bytes.saturating_add(rest.len());
                break;
            } else {
                let take = (TAR_BLOCK - self.header.len()).min(rest.len());
                self.header.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                if self.header.len() == TAR_BLOCK {
                    self.start_member(max_bytes)?;
                    self.header.clear();
                }
            }
        }
        Ok(())
    }

    fn start_member(&mut self, max_bytes: u64) -> Result<(), DecompressError> {
        let header = &self.header;
        if header.iter().all(|&byte| byte == 0) {
            self.zero_bytes = TAR_BLOCK;
            return Ok(());
        }
        if !tar_checksum_valid(header) {
            return Err(tar_corrupt());
        }
        self.count += 1;
        check_archive_entry_count(self.count, "TAR", MAX_TAR_ENTRIES)?;

        let mut path = tar_path(header)?;
        let size = tar_number(&header[124..136]).ok_or_else(tar_corrupt)?;
        let kind = match header[156] {
            b'0' | 0 => {
                if let Some(overridden) = self.next_path.take() {
                    path = overridden;
                }
                if crate::decompress::is_tar_documentation(&path) {
                    TarEntryKind::Documentation
                } else {
                    TarEntryKind::File
                }
            }
            b'5' if size == 0 => TarEntryKind::Directory,
            b'x' if self.next_path.is_none() => TarEntryKind::Pax,
            b'g' => TarEntryKind::GlobalPax,
            b'L' if self.next_path.is_none() => TarEntryKind::LongPath,
            _ => return Err(unsupported_tar_entry()),
        };
        let block_size = u64::try_from(TAR_BLOCK).map_err(|_| tar_corrupt())?;
        let remainder = usize::try_from(size % block_size).map_err(|_| tar_corrupt())?;
        let padding = (TAR_BLOCK - remainder) % TAR_BLOCK;
        let padding_bytes = u64::try_from(padding).map_err(|_| tar_corrupt())?;
        let member_bytes = self
            .member_bytes
            .checked_add(block_size)
            .and_then(|bytes| bytes.checked_add(size))
            .and_then(|bytes| bytes.checked_add(padding_bytes));
        // Each archive also needs at least two final zero blocks.
        self.member_bytes = member_bytes
            .filter(|&bytes| bytes <= max_bytes.saturating_sub(2 * block_size))
            .ok_or(DecompressError::TooLarge {
                flag: self.size_flag,
                limit_bytes: max_bytes,
            })?;
        let member = TarMember {
            kind,
            path,
            remaining: size,
            padding,
            data: ArchiveText::default(),
        };
        if size == 0 {
            self.finish_member(member)
        } else {
            self.member = Some(member);
            Ok(())
        }
    }

    fn finish_member(&mut self, member: TarMember) -> Result<(), DecompressError> {
        self.padding = member.padding;
        match member.kind {
            TarEntryKind::File => {
                self.output
                    .tar_paths
                    .push(member.path.trim_start_matches("./").to_owned());
                self.output.members.push(member.data.finish()?);
            }
            TarEntryKind::Documentation => {}
            TarEntryKind::Directory => {
                self.next_path.take();
            }
            TarEntryKind::Pax => self.next_path = pax_path(&member.data.buf, false)?,
            TarEntryKind::GlobalPax => {
                pax_path(&member.data.buf, true)?;
            }
            TarEntryKind::LongPath => {
                self.next_path = Some(checked_tar_path(tar_field(&member.data.buf))?);
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<AnalyzedStream, DecompressError> {
        if self.next_path.is_some()
            || self.zero_bytes < 2 * TAR_BLOCK
            || !self.zero_bytes.is_multiple_of(TAR_BLOCK)
        {
            return Err(tar_corrupt());
        }
        if self.output.members.is_empty() {
            return Err(DecompressError::EmptyArchive);
        }
        Ok(self.output)
    }
}

fn check_archive_entry_count(
    count: usize,
    kind: &str,
    limit: usize,
) -> Result<(), DecompressError> {
    if count > limit {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipTooManyEntries,
            reason: format!("{kind} archive exceeds {limit}-entry limit"),
        });
    }
    Ok(())
}

#[derive(Default)]
struct ArchiveText {
    buf: Vec<u8>,
    screen: TextScreen,
}

impl ArchiveText {
    fn push(&mut self, chunk: &[u8]) -> Result<(), DecompressError> {
        let previous = self.buf.len();
        self.buf.extend_from_slice(chunk);
        // Wait for the longest Unicode BOM before classifying NULs in the prefix.
        if self.buf.len() < 4 {
            return Ok(());
        }
        if previous < TAR_BLOCK {
            check_leading_magic(&self.buf)?;
            if looks_like_tar(&self.buf) {
                return Err(DecompressError::Flagged {
                    flag: StreamFlag::NestedArchive,
                    reason: "rejected nested TAR archive payload".to_owned(),
                });
            }
        }
        self.screen.inspect(&self.buf)
    }

    fn finish(self) -> Result<Vec<u8>, DecompressError> {
        self.screen.finish(&self.buf)?;
        Ok(self.buf)
    }
}

fn has_binary_controls(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\t' | b'\r' | b'\n'))
}

fn binary_text_error() -> DecompressError {
    DecompressError::Flagged {
        flag: StreamFlag::UnwantedBinary,
        reason: "decoded feed text contains binary control bytes or malformed wide text".to_owned(),
    }
}

fn check_stream_member_limit(count: usize) -> Result<(), DecompressError> {
    if count >= MAX_STREAM_MEMBERS {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::TooManyStreamMembers,
            reason: format!("compressed stream exceeds {MAX_STREAM_MEMBERS}-member limit"),
        });
    }
    Ok(())
}

fn could_be_tar_name_prefix(bytes: &[u8]) -> bool {
    let name = &bytes[..bytes.len().min(100)];
    let end = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    !name[..end].iter().any(u8::is_ascii_control) && name[end..].iter().all(|&byte| byte == 0)
}

struct MemberInspector {
    buf: Vec<u8>,
    tar: Option<Box<TarStreamDecoder>>,
    decoded_len: u64,
    screen: TextScreen,
    size_flag: StreamFlag,
}

impl MemberInspector {
    const fn new(size_flag: StreamFlag) -> Self {
        Self {
            buf: Vec::new(),
            tar: None,
            decoded_len: 0,
            screen: TextScreen::new(),
            size_flag,
        }
    }

    fn push(&mut self, chunk: &[u8], max_bytes: u64) -> Result<(), DecompressError> {
        self.decoded_len = self
            .decoded_len
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if self.decoded_len > max_bytes {
            return Err(DecompressError::TooLarge {
                flag: self.size_flag,
                limit_bytes: max_bytes,
            });
        }
        if let Some(tar) = &mut self.tar {
            return tar.feed(chunk, max_bytes);
        }

        let prev_len = self.buf.len();
        let take = TAR_BLOCK.saturating_sub(prev_len).min(chunk.len());
        self.buf.extend_from_slice(&chunk[..take]);
        if prev_len < TAR_BLOCK {
            check_leading_magic(&self.buf)?;
        }
        if prev_len < TAR_BLOCK
            && (looks_like_tar(&self.buf) || starts_with_empty_tar_block(&self.buf))
        {
            let mut tar = Box::new(TarStreamDecoder::new(self.size_flag));
            tar.feed(&std::mem::take(&mut self.buf), max_bytes)?;
            tar.feed(&chunk[take..], max_bytes)?;
            self.tar = Some(tar);
            return Ok(());
        }
        self.buf.extend_from_slice(&chunk[take..]);
        if self.buf.len() < 4 {
            return Ok(());
        }
        // A partial TAR header can contain NUL padding. Defer screening
        // while the first header could still be a TAR archive.
        if self.buf.len() < TAR_BLOCK
            && wide_bom(&self.buf).is_none()
            && self.buf[self.screen.checked..].contains(&0)
            && could_be_tar_name_prefix(&self.buf)
        {
            return Ok(());
        }
        self.screen.inspect(&self.buf)
    }

    fn finish(self, kind: ArchiveKind) -> Result<AnalyzedStream, DecompressError> {
        if let Some(tar) = self.tar {
            return tar.finish();
        }
        self.screen.finish(&self.buf)?;
        Ok(AnalyzedStream::new(kind, vec![self.buf]))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GzCStringNext {
    AfterName,
    AfterComment,
}

#[derive(Debug)]
enum GzPhase {
    HeaderFixed { buf: [u8; 10], filled: usize },
    HeaderXlen { buf: [u8; 2], filled: usize },
    HeaderExtra { remaining: usize },
    HeaderCString { next: GzCStringNext, seen: usize },
    HeaderHcrc { buf: [u8; 2], filled: usize },
    DeflateBody,
    Trailer { buf: [u8; 8], filled: usize },
    BetweenMembers,
}

struct GzipStreamDecoder {
    phase: GzPhase,
    flags: u8,
    hdr_crc: flate2::Crc,
    body_crc: flate2::Crc,
    dec: flate2::Decompress,
    active: MemberInspector,
    completed: usize,
    wire_bytes: u64,
}

impl GzipStreamDecoder {
    fn new() -> Self {
        Self {
            phase: GzPhase::HeaderFixed {
                buf: [0; 10],
                filled: 0,
            },
            flags: 0,
            hdr_crc: flate2::Crc::new(),
            body_crc: flate2::Crc::new(),
            dec: flate2::Decompress::new(false),
            active: MemberInspector::new(StreamFlag::DecompressedTooLarge),
            completed: 0,
            wire_bytes: 0,
        }
    }

    fn next_phase_after_extra(&self) -> GzPhase {
        if self.flags & GZ_FNAME != 0 {
            GzPhase::HeaderCString {
                next: GzCStringNext::AfterName,
                seen: 0,
            }
        } else {
            self.next_phase_after_name()
        }
    }

    fn next_phase_after_name(&self) -> GzPhase {
        if self.flags & GZ_FCOMMENT != 0 {
            GzPhase::HeaderCString {
                next: GzCStringNext::AfterComment,
                seen: 0,
            }
        } else {
            self.next_phase_after_comment()
        }
    }

    const fn next_phase_after_comment(&self) -> GzPhase {
        if self.flags & GZ_FHCRC != 0 {
            GzPhase::HeaderHcrc {
                buf: [0; 2],
                filled: 0,
            }
        } else {
            GzPhase::DeflateBody
        }
    }

    fn feed(&mut self, mut rest: &[u8], max_bytes: u64) -> Result<(), DecompressError> {
        let chunk_u64 = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        self.wire_bytes = self.wire_bytes.saturating_add(chunk_u64);
        if self.wire_bytes > max_bytes.saturating_add(COMPRESSED_WIRE_OVERHEAD_BYTES) {
            return Err(DecompressError::TooLarge {
                flag: StreamFlag::StreamTooLarge,
                limit_bytes: max_bytes,
            });
        }
        while !rest.is_empty() {
            rest = self.step(rest, max_bytes)?;
        }
        Ok(())
    }

    fn step<'a>(&mut self, rest: &'a [u8], max_bytes: u64) -> Result<&'a [u8], DecompressError> {
        match &mut self.phase {
            GzPhase::BetweenMembers => {
                if rest[0] != GZIP_MAGIC[0] {
                    return Err(DecompressError::CorruptStream(
                        "trailing non-gzip garbage after gzip member".to_owned(),
                    ));
                }
                check_stream_member_limit(self.completed)?;
                self.phase = GzPhase::HeaderFixed {
                    buf: [0; 10],
                    filled: 0,
                };
                Ok(rest)
            }
            GzPhase::HeaderFixed { .. }
            | GzPhase::HeaderXlen { .. }
            | GzPhase::HeaderExtra { .. }
            | GzPhase::HeaderCString { .. }
            | GzPhase::HeaderHcrc { .. } => self.step_header(rest),
            GzPhase::DeflateBody => self.step_deflate(rest, max_bytes),
            GzPhase::Trailer { .. } => self.step_trailer(rest),
        }
    }

    fn step_header<'a>(&mut self, rest: &'a [u8]) -> Result<&'a [u8], DecompressError> {
        match &mut self.phase {
            GzPhase::HeaderFixed { buf, filled } => {
                let take = rest.len().min(10 - *filled);
                buf[*filled..*filled + take].copy_from_slice(&rest[..take]);
                *filled += take;
                if *filled == 10 {
                    if buf[0..2] != GZIP_MAGIC || buf[2] != 8 || (buf[3] & GZ_FRESERVED) != 0 {
                        return Err(DecompressError::CorruptStream(
                            "invalid gzip member header".to_owned(),
                        ));
                    }
                    self.flags = buf[3];
                    self.hdr_crc.reset();
                    if self.flags & GZ_FHCRC != 0 {
                        self.hdr_crc.update(buf);
                    }
                    self.phase = if self.flags & GZ_FEXTRA != 0 {
                        GzPhase::HeaderXlen {
                            buf: [0; 2],
                            filled: 0,
                        }
                    } else {
                        self.next_phase_after_extra()
                    };
                }
                Ok(&rest[take..])
            }
            GzPhase::HeaderXlen { buf, filled } => {
                let take = rest.len().min(2 - *filled);
                buf[*filled..*filled + take].copy_from_slice(&rest[..take]);
                *filled += take;
                if *filled == 2 {
                    if self.flags & GZ_FHCRC != 0 {
                        self.hdr_crc.update(buf);
                    }
                    let xlen = usize::from(u16::from_le_bytes(*buf));
                    self.phase = GzPhase::HeaderExtra { remaining: xlen };
                }
                Ok(&rest[take..])
            }
            GzPhase::HeaderExtra { remaining } => {
                let take = rest.len().min(*remaining);
                if self.flags & GZ_FHCRC != 0 {
                    self.hdr_crc.update(&rest[..take]);
                }
                *remaining -= take;
                if *remaining == 0 {
                    self.phase = self.next_phase_after_extra();
                }
                Ok(&rest[take..])
            }
            GzPhase::HeaderCString { .. } => self.step_header_cstring(rest),
            GzPhase::HeaderHcrc { buf, filled } => {
                let take = rest.len().min(2 - *filled);
                buf[*filled..*filled + take].copy_from_slice(&rest[..take]);
                *filled += take;
                if *filled == 2 {
                    let expected = u16::from_le_bytes(*buf);
                    let actual = u16::try_from(self.hdr_crc.sum() & 0xffff).unwrap_or(0);
                    if expected != actual {
                        return Err(DecompressError::CorruptStream(
                            "gzip header FHCRC16 mismatch".to_owned(),
                        ));
                    }
                    self.phase = GzPhase::DeflateBody;
                }
                Ok(&rest[take..])
            }
            GzPhase::DeflateBody | GzPhase::Trailer { .. } | GzPhase::BetweenMembers => Ok(rest),
        }
    }

    fn step_header_cstring<'a>(&mut self, rest: &'a [u8]) -> Result<&'a [u8], DecompressError> {
        let GzPhase::HeaderCString { next, seen } = &mut self.phase else {
            return Ok(rest);
        };
        let next_kind = *next;
        if let Some(nul_pos) = rest.iter().position(|&b| b == 0) {
            if seen.saturating_add(nul_pos) > MAX_GZ_HEADER_STR_LEN {
                return Err(DecompressError::CorruptStream(
                    "gzip header string exceeds maximum length".to_owned(),
                ));
            }
            let consumed = nul_pos + 1;
            if self.flags & GZ_FHCRC != 0 {
                self.hdr_crc.update(&rest[..consumed]);
            }
            self.phase = match next_kind {
                GzCStringNext::AfterName => self.next_phase_after_name(),
                GzCStringNext::AfterComment => self.next_phase_after_comment(),
            };
            Ok(&rest[consumed..])
        } else {
            *seen = seen.saturating_add(rest.len());
            if *seen > MAX_GZ_HEADER_STR_LEN {
                return Err(DecompressError::CorruptStream(
                    "gzip header string exceeds maximum length".to_owned(),
                ));
            }
            if self.flags & GZ_FHCRC != 0 {
                self.hdr_crc.update(rest);
            }
            Ok(&[])
        }
    }

    fn step_deflate<'a>(
        &mut self,
        mut rest: &'a [u8],
        max_bytes: u64,
    ) -> Result<&'a [u8], DecompressError> {
        let mut scratch = [0u8; DECOMPRESS_SCRATCH_LEN];
        loop {
            let before_in = self.dec.total_in();
            let before_out = self.dec.total_out();
            let status = self
                .dec
                .decompress(rest, &mut scratch, flate2::FlushDecompress::None)
                .map_err(|err| DecompressError::CorruptStream(format!("gzip deflate: {err}")))?;
            let consumed = usize::try_from(self.dec.total_in() - before_in).unwrap_or(0);
            let produced = usize::try_from(self.dec.total_out() - before_out).unwrap_or(0);
            rest = &rest[consumed..];

            if produced > 0 {
                self.body_crc.update(&scratch[..produced]);
                self.active.push(&scratch[..produced], max_bytes)?;
            }

            if status == flate2::Status::StreamEnd {
                self.completed += 1;
                self.phase = GzPhase::Trailer {
                    buf: [0; 8],
                    filled: 0,
                };
                return Ok(rest);
            }
            if consumed == 0 && produced == 0 {
                if rest.is_empty() {
                    return Ok(rest);
                }
                return Err(DecompressError::CorruptStream(
                    "stalled gzip deflate stream".to_owned(),
                ));
            }
        }
    }

    fn step_trailer<'a>(&mut self, rest: &'a [u8]) -> Result<&'a [u8], DecompressError> {
        let GzPhase::Trailer { buf, filled } = &mut self.phase else {
            return Ok(rest);
        };
        let take = rest.len().min(8 - *filled);
        buf[*filled..*filled + take].copy_from_slice(&rest[..take]);
        *filled += take;
        if *filled == 8 {
            let expected_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let expected_isize = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if expected_crc != self.body_crc.sum() || expected_isize != self.body_crc.amount() {
                return Err(DecompressError::CorruptStream(
                    "gzip CRC32 or ISIZE trailer mismatch".to_owned(),
                ));
            }
            self.dec.reset(false);
            self.body_crc.reset();
            self.phase = GzPhase::BetweenMembers;
        }
        Ok(&rest[take..])
    }

    fn finish(self) -> Result<AnalyzedStream, DecompressError> {
        if !matches!(self.phase, GzPhase::BetweenMembers) || self.completed == 0 {
            return Err(DecompressError::CorruptStream(
                "truncated gzip stream (missing deflate end or 8-byte CRC32/ISIZE trailer)"
                    .to_owned(),
            ));
        }
        self.active.finish(ArchiveKind::Gzip)
    }
}

struct Bzip2StreamDecoder {
    dec: bzip2::Decompress,
    in_active_member: bool,
    pending_header: Vec<u8>,
    active: MemberInspector,
    completed: usize,
    wire_bytes: u64,
}

impl Bzip2StreamDecoder {
    fn new() -> Self {
        Self {
            dec: bzip2::Decompress::new(false),
            in_active_member: true,
            pending_header: Vec::with_capacity(4),
            active: MemberInspector::new(StreamFlag::DecompressedTooLarge),
            completed: 0,
            wire_bytes: 0,
        }
    }

    fn feed(&mut self, mut rest: &[u8], max_bytes: u64) -> Result<(), DecompressError> {
        let chunk_u64 = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        self.wire_bytes = self.wire_bytes.saturating_add(chunk_u64);
        if self.wire_bytes > max_bytes.saturating_add(COMPRESSED_WIRE_OVERHEAD_BYTES) {
            return Err(DecompressError::TooLarge {
                flag: StreamFlag::StreamTooLarge,
                limit_bytes: max_bytes,
            });
        }
        while !rest.is_empty() {
            if self.in_active_member {
                rest = self.step_active(rest, max_bytes)?;
            } else {
                rest = self.step_between(rest, max_bytes)?;
            }
        }
        Ok(())
    }

    fn step_active<'a>(
        &mut self,
        mut rest: &'a [u8],
        max_bytes: u64,
    ) -> Result<&'a [u8], DecompressError> {
        let mut scratch = [0u8; DECOMPRESS_SCRATCH_LEN];
        loop {
            let before_in = self.dec.total_in();
            let before_out = self.dec.total_out();
            let status = self
                .dec
                .decompress(rest, &mut scratch)
                .map_err(|err| DecompressError::CorruptStream(format!("bzip2: {err}")))?;
            let consumed = usize::try_from(self.dec.total_in() - before_in).unwrap_or(0);
            let produced = usize::try_from(self.dec.total_out() - before_out).unwrap_or(0);
            rest = &rest[consumed..];

            if produced > 0 {
                self.active.push(&scratch[..produced], max_bytes)?;
            }

            if status == bzip2::Status::StreamEnd {
                self.completed += 1;
                self.in_active_member = false;
                return Ok(rest);
            }
            if consumed == 0 && produced == 0 {
                if rest.is_empty() {
                    return Ok(rest);
                }
                return Err(DecompressError::CorruptStream(
                    "stalled bzip2 stream".to_owned(),
                ));
            }
        }
    }

    fn step_between<'a>(
        &mut self,
        rest: &'a [u8],
        max_bytes: u64,
    ) -> Result<&'a [u8], DecompressError> {
        let take = rest.len().min(4 - self.pending_header.len());
        self.pending_header.extend_from_slice(&rest[..take]);
        let hdr = self.pending_header.as_slice();
        let valid_prefix = (hdr.is_empty() || hdr[0] == b'B')
            && (hdr.len() < 2 || hdr[1] == b'Z')
            && (hdr.len() < 3 || hdr[2] == b'h')
            && (hdr.len() < 4 || matches!(hdr[3], b'1'..=b'9'));
        if !valid_prefix {
            return Err(DecompressError::CorruptStream(
                "trailing non-bzip2 bytes after bzip2 stream".to_owned(),
            ));
        }
        if self.pending_header.len() == 4 {
            let header_copy = self.pending_header.clone();
            self.pending_header.clear();
            self.dec = bzip2::Decompress::new(false);
            check_stream_member_limit(self.completed)?;
            self.in_active_member = true;
            let leftover = self.step_active(&header_copy, max_bytes)?;
            if !leftover.is_empty() {
                return Err(DecompressError::CorruptStream(
                    "bzip2 decoder rejected stream header".to_owned(),
                ));
            }
        }
        Ok(&rest[take..])
    }

    fn finish(self) -> Result<AnalyzedStream, DecompressError> {
        if self.in_active_member || !self.pending_header.is_empty() || self.completed == 0 {
            return Err(DecompressError::CorruptStream(
                "truncated bzip2 stream (EOF before StreamEnd)".to_owned(),
            ));
        }
        self.active.finish(ArchiveKind::Bzip2)
    }
}

const ZIP_RATIO_LIMIT: u64 = 200;
const ZIP_RATIO_MIN_BYTES: u64 = 65_536;
const ZIP64_EXTRA_ID: u16 = 1;

fn starts_zip_record(bytes: &[u8]) -> bool {
    [
        ZIP_LOCAL_HEADER_MAGIC,
        ZIP_CENTRAL_DIR_MAGIC,
        ZIP_EOCD_MAGIC,
        ZIP_ZIP64_EOCD_MAGIC,
    ]
    .iter()
    .any(|signature| bytes.starts_with(signature))
}

fn zip_corrupt() -> DecompressError {
    DecompressError::CorruptStream("invalid zip member framing, size, or CRC32".to_owned())
}

fn zip_bomb_size(max_bytes: u64) -> DecompressError {
    DecompressError::TooLarge {
        flag: StreamFlag::ZipBombSize,
        limit_bytes: max_bytes,
    }
}

fn zip_encrypted() -> DecompressError {
    DecompressError::Flagged {
        flag: StreamFlag::ZipEncrypted,
        reason: "encrypted zip archive entries are forbidden".to_owned(),
    }
}

fn check_zip_file_type(mode: u32) -> Result<(), DecompressError> {
    if matches!(mode & 0o170_000, 0 | 0o100_000 | 0o040_000) {
        Ok(())
    } else {
        Err(DecompressError::Flagged {
            flag: StreamFlag::ZipUnsupportedEntry,
            reason: "ZIP contains a link or special file".to_owned(),
        })
    }
}

fn zip_method(method: u16) -> Result<zip::CompressionMethod, DecompressError> {
    match method {
        0 => Ok(zip::CompressionMethod::Stored),
        8 => Ok(zip::CompressionMethod::Deflated),
        _ => Err(DecompressError::Flagged {
            flag: StreamFlag::ZipUnsupportedMethod,
            reason: format!("unsupported ZIP compression method {method}"),
        }),
    }
}

fn zip_u16(bytes: &[u8]) -> u16 {
    bytes.first_chunk().copied().map_or(0, u16::from_le_bytes)
}

fn zip_u32(bytes: &[u8]) -> u32 {
    bytes.first_chunk().copied().map_or(0, u32::from_le_bytes)
}

fn zip_u64(bytes: &[u8]) -> u64 {
    bytes.first_chunk().copied().map_or(0, u64::from_le_bytes)
}

fn zip64_extra(mut extra: &[u8]) -> Option<&[u8]> {
    while let Some((header, tail)) = extra.split_first_chunk::<4>() {
        let (field, remaining) = tail.split_at_checked(usize::from(zip_u16(&header[2..])))?;
        if zip_u16(header) == ZIP64_EXTRA_ID {
            return Some(field);
        }
        extra = remaining;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ZipSizes {
    compressed: u64,
    decoded: u64,
}

impl ZipSizes {
    fn from_local(header: &[u8], extra: &[u8]) -> Result<(Self, bool), DecompressError> {
        let compressed = zip_u32(&header[18..]);
        let decoded = zip_u32(&header[22..]);
        let zip64 = compressed == u32::MAX || decoded == u32::MAX;
        let [decoded, compressed] = resolve_zip64([decoded, compressed], extra)?;
        Ok((
            Self {
                compressed,
                decoded,
            },
            zip64,
        ))
    }
}

// ZIP64 lists only the fields whose legacy values contain the all-ones sentinel.
fn resolve_zip64<const N: usize>(
    legacy: [u32; N],
    extra: &[u8],
) -> Result<[u64; N], DecompressError> {
    let mut values = legacy.map(u64::from);
    if legacy.contains(&u32::MAX) {
        let mut extended = zip64_extra(extra).ok_or_else(zip_corrupt)?;
        for (raw, value) in legacy.into_iter().zip(&mut values) {
            if raw == u32::MAX {
                let (field, rest) = extended.split_first_chunk::<8>().ok_or_else(zip_corrupt)?;
                *value = u64::from_le_bytes(*field);
                extended = rest;
            }
        }
    }
    Ok(values)
}

struct ZipDescriptor {
    crc: u32,
    sizes: ZipSizes,
    len: usize,
}

impl ZipDescriptor {
    fn read(bytes: &[u8], zip64: bool, signed: bool) -> Option<Self> {
        let fields = if signed {
            bytes.strip_prefix(&ZIP_SPANNED_MAGIC)?
        } else {
            bytes
        };
        let fields_len = if zip64 { 20 } else { 12 };
        let fields = fields.get(..fields_len)?;
        let sizes = if zip64 {
            ZipSizes {
                compressed: zip_u64(&fields[4..]),
                decoded: zip_u64(&fields[12..]),
            }
        } else {
            ZipSizes {
                compressed: u64::from(zip_u32(&fields[4..])),
                decoded: u64::from(zip_u32(&fields[8..])),
            }
        };
        Some(Self {
            crc: zip_u32(fields),
            sizes,
            len: fields_len + 4 * usize::from(signed),
        })
    }
}

struct ZipLocalEntry {
    header_start: usize,
    data_start: usize,
    name_end: usize,
    method: zip::CompressionMethod,
    declared: Option<ZipSizes>,
    local_crc: Option<u32>,
    descriptor_zip64: Option<bool>,
}

impl ZipLocalEntry {
    fn from_header(
        raw: &[u8],
        header_start: usize,
        decoded_budget: u64,
        max_bytes: u64,
    ) -> Result<Option<Self>, DecompressError> {
        let Some(fixed) = raw[header_start..].get(..30) else {
            return Ok(None);
        };
        let flags = zip_u16(&fixed[6..]);
        if flags & 0x41 != 0 {
            return Err(zip_encrypted());
        }
        let method = zip_method(zip_u16(&fixed[8..]))?;
        let uses_descriptor = flags & 8 != 0;
        let decoded = zip_u32(&fixed[22..]);
        if !uses_descriptor && decoded != u32::MAX && u64::from(decoded) > decoded_budget {
            return Err(zip_bomb_size(max_bytes));
        }
        let name_end = header_start + 30 + usize::from(zip_u16(&fixed[26..]));
        let data_start = name_end + usize::from(zip_u16(&fixed[28..]));
        let Some(name) = raw.get(header_start + 30..name_end) else {
            return Ok(None);
        };
        validate_zip_member_path(name)?;
        let Some(extra) = raw.get(name_end..data_start) else {
            return Ok(None);
        };
        let (sizes, zip64) = ZipSizes::from_local(fixed, extra)?;
        if !uses_descriptor && sizes.decoded > decoded_budget {
            return Err(zip_bomb_size(max_bytes));
        }
        if !uses_descriptor
            && method == zip::CompressionMethod::Stored
            && sizes.compressed != sizes.decoded
        {
            return Err(zip_corrupt());
        }
        Ok(Some(Self {
            header_start,
            data_start,
            name_end,
            method,
            declared: (!uses_descriptor).then_some(sizes),
            local_crc: (!uses_descriptor).then(|| zip_u32(&fixed[14..])),
            descriptor_zip64: uses_descriptor.then_some(zip64),
        }))
    }

    fn name<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        &raw[self.header_start + 30..self.name_end]
    }
}

struct ZipMember {
    header: ZipLocalEntry,
    deflate: Option<flate2::Decompress>,
    text: ArchiveText,
    ignore_content: bool,
    crc: flate2::Crc,
    compressed: u64,
    decoded_len: u64,
    at_descriptor: bool,
}

impl ZipMember {
    fn new(local: ZipLocalEntry, ignore_content: bool) -> Self {
        Self {
            deflate: (local.method == zip::CompressionMethod::Deflated)
                .then(|| flate2::Decompress::new(false)),
            header: local,
            text: ArchiveText::default(),
            ignore_content,
            crc: flate2::Crc::new(),
            compressed: 0,
            decoded_len: 0,
            at_descriptor: false,
        }
    }

    fn sizes(&self) -> ZipSizes {
        ZipSizes {
            compressed: self.compressed,
            decoded: self.decoded_len,
        }
    }

    fn push(&mut self, chunk: &[u8], budget: u64, max_bytes: u64) -> Result<(), DecompressError> {
        let len = self
            .decoded_len
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if len > budget
            || self
                .header
                .declared
                .is_some_and(|sizes| len > sizes.decoded)
        {
            return Err(zip_bomb_size(max_bytes));
        }
        if self.deflate.is_some()
            && len
                > self
                    .compressed
                    .saturating_mul(ZIP_RATIO_LIMIT)
                    .max(ZIP_RATIO_MIN_BYTES)
        {
            return Err(DecompressError::Flagged {
                flag: StreamFlag::ZipBombSize,
                reason: format!("ZIP member expansion exceeds {ZIP_RATIO_LIMIT}:1"),
            });
        }
        self.crc.update(chunk);
        self.decoded_len = len;
        if self.ignore_content {
            Ok(())
        } else {
            self.text.push(chunk)
        }
    }

    fn inspect(
        &mut self,
        mut rest: &[u8],
        budget: u64,
        max_bytes: u64,
    ) -> Result<(usize, bool), DecompressError> {
        let available = rest.len();
        if !self.at_descriptor {
            if self.deflate.is_some() {
                let (used, ended) = self.inflate(rest, budget, max_bytes)?;
                rest = &rest[used..];
                if !ended {
                    return Ok((used, false));
                }
            } else if let Some(sizes) = self.header.declared {
                let remaining = sizes.compressed - self.compressed;
                let take = rest
                    .len()
                    .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                self.push(&rest[..take], budget, max_bytes)?;
                self.compressed += u64::try_from(take).unwrap_or(u64::MAX);
                return Ok((take, self.compressed == sizes.compressed));
            } else {
                return self.inspect_stored_descriptor(rest, budget, max_bytes);
            }
            if let Some(declared) = self.header.declared {
                if self.sizes() != declared {
                    return Err(zip_corrupt());
                }
                return Ok((available - rest.len(), true));
            }
            self.at_descriptor = true;
        }
        let zip64 = self.header.descriptor_zip64.ok_or_else(zip_corrupt)?;
        let descriptor = [true, false].into_iter().find_map(|signed| {
            ZipDescriptor::read(rest, zip64, signed)
                .filter(|d| d.sizes == self.sizes() && d.crc == self.crc.sum())
        });
        if let Some(descriptor) = descriptor {
            return Ok((available - rest.len() + descriptor.len, true));
        }
        let signed = rest.starts_with(&ZIP_SPANNED_MAGIC);
        if ZipDescriptor::read(rest, zip64, signed).is_some() {
            return Err(zip_corrupt());
        }
        Ok((available - rest.len(), false))
    }

    fn inflate(
        &mut self,
        mut rest: &[u8],
        budget: u64,
        max_bytes: u64,
    ) -> Result<(usize, bool), DecompressError> {
        let available = rest.len();
        let mut scratch = [0; DECOMPRESS_SCRATCH_LEN];
        loop {
            let dec = self.deflate.as_mut().ok_or_else(zip_corrupt)?;
            let before_in = dec.total_in();
            let before_out = dec.total_out();
            let status = dec
                .decompress(rest, &mut scratch, flate2::FlushDecompress::None)
                .map_err(|err| DecompressError::CorruptStream(format!("ZIP deflate: {err}")))?;
            let used = usize::try_from(dec.total_in() - before_in).map_err(|_| zip_corrupt())?;
            let produced =
                usize::try_from(dec.total_out() - before_out).map_err(|_| zip_corrupt())?;
            self.compressed = dec.total_in();
            rest = &rest[used..];
            self.push(&scratch[..produced], budget, max_bytes)?;
            if self
                .header
                .declared
                .is_some_and(|sizes| self.compressed > sizes.compressed)
            {
                return Err(zip_corrupt());
            }
            if status == flate2::Status::StreamEnd {
                return Ok((available - rest.len(), true));
            }
            if used == 0 && produced == 0 {
                if !rest.is_empty() {
                    return Err(zip_corrupt());
                }
                return Ok((available, false));
            }
        }
    }

    fn inspect_stored_descriptor(
        &mut self,
        rest: &[u8],
        budget: u64,
        max_bytes: u64,
    ) -> Result<(usize, bool), DecompressError> {
        let zip64 = self.header.descriptor_zip64.ok_or_else(zip_corrupt)?;
        let descriptor_len = if zip64 { 20 } else { 12 };
        let initial = self.compressed;
        let mut inspected = 0;
        let mut offset = 0;
        // Stored data has no end-of-stream marker. The sizes and checksum identify
        // its descriptor. A signature or following ZIP record resolves bad CRCs.
        while let Some(candidate) = rest
            .get(offset..)
            .filter(|tail| tail.len() >= descriptor_len)
        {
            let size = initial.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
            let has_signature = candidate.starts_with(&ZIP_SPANNED_MAGIC);
            let signed = ZipDescriptor::read(candidate, zip64, true);
            if has_signature && signed.is_none() {
                break;
            }
            for (descriptor, signed) in [
                (signed, true),
                (ZipDescriptor::read(candidate, zip64, false), false),
            ] {
                let Some(descriptor) =
                    descriptor.filter(|d| d.sizes.compressed == size && d.sizes.decoded == size)
                else {
                    continue;
                };
                self.push(&rest[inspected..offset], budget, max_bytes)?;
                self.compressed = size;
                inspected = offset;
                if descriptor.crc == self.crc.sum() {
                    return Ok((offset + descriptor.len, true));
                }
                let next = &candidate[descriptor.len..];
                if signed || starts_zip_record(next) {
                    return Err(zip_corrupt());
                }
                if next.len() < 4 {
                    return Ok((offset, false));
                }
            }
            offset += 1;
        }
        self.push(&rest[inspected..offset], budget, max_bytes)?;
        self.compressed = initial.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
        Ok((offset, false))
    }

    fn finish(self) -> Result<ZipRecord, DecompressError> {
        let crc = self.crc.sum();
        if self
            .header
            .local_crc
            .is_some_and(|expected| expected != crc)
        {
            return Err(zip_corrupt());
        }
        let decoded = if self.ignore_content {
            Vec::new()
        } else {
            self.text.finish()?
        };
        Ok(ZipRecord {
            header: self.header,
            compressed: self.compressed,
            decoded_len: self.decoded_len,
            decoded,
            crc,
        })
    }
}

struct ZipRecord {
    header: ZipLocalEntry,
    compressed: u64,
    decoded_len: u64,
    decoded: Vec<u8>,
    crc: u32,
}

struct ZipStreamDecoder {
    raw: Vec<u8>,
    cursor: usize,
    records: Vec<ZipRecord>,
    active: Option<ZipMember>,
    decoded_bytes: u64,
    directory_start: Option<usize>,
    directory_entries: usize,
    footer_end: Option<usize>,
}

impl ZipStreamDecoder {
    const fn new() -> Self {
        Self {
            raw: Vec::new(),
            cursor: 0,
            records: Vec::new(),
            active: None,
            decoded_bytes: 0,
            directory_start: None,
            directory_entries: 0,
            footer_end: None,
        }
    }

    fn feed(&mut self, chunk: &[u8], max_bytes: u64) -> Result<(), DecompressError> {
        let raw_len = u64::try_from(self.raw.len().saturating_add(chunk.len())).unwrap_or(u64::MAX);
        if raw_len > max_bytes.saturating_add(ZIP_WIRE_OVERHEAD_BYTES) {
            return Err(DecompressError::TooLarge {
                flag: StreamFlag::StreamTooLarge,
                limit_bytes: max_bytes,
            });
        }
        self.raw.extend_from_slice(chunk);
        loop {
            if self.directory_start.is_some() {
                return self.inspect_directory(max_bytes);
            }
            let budget = max_bytes.saturating_sub(self.decoded_bytes);
            if let Some(active) = &mut self.active {
                let (used, complete) =
                    active.inspect(&self.raw[self.cursor..], budget, max_bytes)?;
                self.cursor += used;
                if !complete {
                    break;
                }
                if let Some(member) = self.active.take() {
                    self.decoded_bytes += member.sizes().decoded;
                    self.records.push(member.finish()?);
                }
            } else if !self.read_local(budget, max_bytes)? {
                break;
            }
        }
        Ok(())
    }

    fn read_local(&mut self, budget: u64, max_bytes: u64) -> Result<bool, DecompressError> {
        let Some(signature) = self.raw[self.cursor..].first_chunk::<4>() else {
            return Ok(false);
        };
        match *signature {
            ZIP_LOCAL_HEADER_MAGIC => {
                check_archive_entry_count(self.records.len() + 1, "ZIP", MAX_ZIP_ENTRIES)?;
                let Some(local) =
                    ZipLocalEntry::from_header(&self.raw, self.cursor, budget, max_bytes)?
                else {
                    return Ok(false);
                };
                self.cursor = local.data_start;
                let ignore_content = std::str::from_utf8(local.name(&self.raw))
                    .is_ok_and(crate::decompress::is_tar_documentation);
                self.active = Some(ZipMember::new(local, ignore_content));
                Ok(true)
            }
            ZIP_CENTRAL_DIR_MAGIC | ZIP_EOCD_MAGIC | ZIP_ZIP64_EOCD_MAGIC => {
                self.directory_start = Some(self.cursor);
                Ok(true)
            }
            _ => Err(zip_corrupt()),
        }
    }

    fn inspect_directory(&mut self, max_bytes: u64) -> Result<(), DecompressError> {
        while let Some(header) = self.raw[self.cursor..]
            .strip_prefix(&ZIP_CENTRAL_DIR_MAGIC)
            .and_then(|_| self.raw[self.cursor..].get(..46))
        {
            // Unix file types live in the central directory, not the local member headers.
            check_zip_file_type(u32::from(zip_u16(&header[40..])))?;
            if zip_u16(&header[8..]) & 0x41 != 0 {
                return Err(zip_encrypted());
            }
            zip_method(zip_u16(&header[10..]))?;
            let name_len = usize::from(zip_u16(&header[28..]));
            let extra_len = usize::from(zip_u16(&header[30..]));
            let comment_len = usize::from(zip_u16(&header[32..]));
            let legacy = [
                zip_u32(&header[24..]),
                zip_u32(&header[20..]),
                zip_u32(&header[42..]),
            ];
            if legacy[0] != u32::MAX && u64::from(legacy[0]) > max_bytes {
                return Err(zip_bomb_size(max_bytes));
            }
            let name_end = self.cursor + 46 + name_len;
            let extra_end = name_end + extra_len;
            let extra = if legacy.contains(&u32::MAX) {
                let Some(extra) = self.raw.get(name_end..extra_end) else {
                    break;
                };
                extra
            } else {
                &[]
            };
            let [decoded, compressed, offset] = resolve_zip64(legacy, extra)?;
            let record = self
                .records
                .iter()
                .find(|record| u64::try_from(record.header.header_start) == Ok(offset))
                .ok_or_else(zip_corrupt)?;
            if record.crc != zip_u32(&header[16..]) || record.compressed != compressed {
                return Err(zip_corrupt());
            }
            verify_zip_decoded_size(record, decoded, max_bytes)?;
            let Some(name) = self.raw.get(self.cursor + 46..name_end) else {
                break;
            };
            validate_zip_member_path(name)?;
            let end = extra_end + comment_len;
            if end > self.raw.len() {
                break;
            }
            self.directory_entries += 1;
            if self.directory_entries > self.records.len() {
                return Err(zip_corrupt());
            }
            self.cursor = end;
        }
        self.inspect_footer()
    }

    fn inspect_footer(&mut self) -> Result<(), DecompressError> {
        if let Some(end) = self.footer_end {
            return if self.raw.len() == end {
                Ok(())
            } else {
                Err(zip_corrupt())
            };
        }
        let bytes = &self.raw[self.cursor..];
        let Some(signature) = bytes.first_chunk::<4>() else {
            return Ok(());
        };
        let start = self.directory_start.ok_or_else(zip_corrupt)?;
        let directory = ZipDirectory {
            entries: u64::try_from(self.directory_entries).map_err(|_| zip_corrupt())?,
            size: u64::try_from(self.cursor - start).map_err(|_| zip_corrupt())?,
            offset: u64::try_from(start).map_err(|_| zip_corrupt())?,
        };
        let (footer, zip64) = match *signature {
            ZIP_CENTRAL_DIR_MAGIC => return Ok(()), // Partial central directory entry.
            ZIP_EOCD_MAGIC => (bytes, false),
            ZIP_ZIP64_EOCD_MAGIC => {
                let offset = u64::try_from(self.cursor).map_err(|_| zip_corrupt())?;
                let Some(footer) = directory.inspect_zip64_footer(bytes, offset)? else {
                    return Ok(());
                };
                (footer, true)
            }
            _ => return Err(zip_corrupt()),
        };
        let Some(header) = footer.get(..22) else {
            return Ok(());
        };
        if self.directory_entries != self.records.len() {
            return Err(zip_corrupt());
        }
        let comment_len = directory.inspect_classic_footer(header, zip64)?;
        match footer.len().cmp(&(22 + comment_len)) {
            std::cmp::Ordering::Greater => return Err(zip_corrupt()),
            std::cmp::Ordering::Equal => self.footer_end = Some(self.raw.len()),
            std::cmp::Ordering::Less => {}
        }
        Ok(())
    }

    fn finish(self, max_bytes: u64) -> Result<Vec<Vec<u8>>, DecompressError> {
        let directory_start = self.directory_start.ok_or_else(zip_corrupt)?;
        if self.footer_end != Some(self.raw.len()) {
            return Err(zip_corrupt());
        }
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&self.raw))
            .map_err(|err| map_zip_error(err, max_bytes))?;
        if archive.central_directory_start() != u64::try_from(directory_start).unwrap_or(u64::MAX)
            || archive.len() != self.records.len()
        {
            return Err(zip_corrupt());
        }

        let mut members = Vec::new();
        let mut records: Vec<_> = self.records.into_iter().map(Some).collect();
        let mut found_file = false;
        let mut combined_len = 0u64;
        let mut last_ended_with_newline = true;
        for idx in 0..archive.len() {
            let entry = archive
                .by_index_raw(idx)
                .map_err(|err| map_zip_error(err, max_bytes))?;
            if entry.encrypted() {
                return Err(zip_encrypted());
            }
            let header_start = usize::try_from(entry.header_start()).map_err(|_| zip_corrupt())?;
            let record = records
                .iter_mut()
                .find(|record| {
                    record
                        .as_ref()
                        .is_some_and(|r| r.header.header_start == header_start)
                })
                .and_then(Option::take)
                .ok_or_else(zip_corrupt)?;
            verify_zip_record(&entry, &record, &self.raw, max_bytes)?;
            let member_name = entry.name().map_err(|err| map_zip_error(err, max_bytes))?;
            if entry.is_dir() || crate::decompress::is_tar_documentation(member_name.as_ref()) {
                continue;
            }
            found_file = true;
            if !record.decoded.is_empty() {
                combined_len = combined_len
                    .saturating_add(u64::from(!last_ended_with_newline))
                    .saturating_add(entry.size());
                if combined_len > max_bytes {
                    return Err(zip_bomb_size(max_bytes));
                }
                last_ended_with_newline = record.decoded.ends_with(b"\n");
                members.push(record.decoded);
            }
        }
        if !found_file {
            return Err(DecompressError::EmptyArchive);
        }
        Ok(members)
    }
}

struct ZipDirectory {
    entries: u64,
    size: u64,
    offset: u64,
}

impl ZipDirectory {
    fn inspect_classic_footer(&self, header: &[u8], zip64: bool) -> Result<usize, DecompressError> {
        let matches =
            |value: u64, expected, sentinel| value == expected || (zip64 && value == sentinel);
        let short = |offset| u64::from(zip_u16(&header[offset..]));
        let long = |offset| u64::from(zip_u32(&header[offset..]));
        if !header.starts_with(&ZIP_EOCD_MAGIC)
            || short(4) != 0
            || short(6) != 0
            || !matches(short(8), self.entries, u64::from(u16::MAX))
            || !matches(short(10), self.entries, u64::from(u16::MAX))
            || !matches(long(12), self.size, u64::from(u32::MAX))
            || !matches(long(16), self.offset, u64::from(u32::MAX))
        {
            return Err(zip_corrupt());
        }
        Ok(usize::from(zip_u16(&header[20..])))
    }

    fn inspect_zip64_footer<'a>(
        &self,
        bytes: &'a [u8],
        archive_offset: u64,
    ) -> Result<Option<&'a [u8]>, DecompressError> {
        let Some(header) = bytes.get(..56) else {
            return Ok(None);
        };
        let size = zip_u64(&header[4..]);
        if size < 44
            || zip_u32(&header[16..]) != 0
            || zip_u32(&header[20..]) != 0
            || zip_u64(&header[24..]) != self.entries
            || zip_u64(&header[32..]) != self.entries
            || zip_u64(&header[40..]) != self.size
            || zip_u64(&header[48..]) != self.offset
        {
            return Err(zip_corrupt());
        }
        let end = usize::try_from(size)
            .ok()
            .and_then(|size| size.checked_add(12))
            .ok_or_else(zip_corrupt)?;
        let Some((locator, footer)) = bytes.get(end..).and_then(<[u8]>::split_first_chunk::<20>)
        else {
            return Ok(None);
        };
        if !locator.starts_with(&ZIP64_LOCATOR_MAGIC)
            || zip_u32(&locator[4..]) != 0
            || zip_u64(&locator[8..]) != archive_offset
            || zip_u32(&locator[16..]) != 1
        {
            return Err(zip_corrupt());
        }
        Ok(Some(footer))
    }
}

fn verify_zip_record<R: std::io::Read + std::io::Seek>(
    entry: &zip::read::ZipFile<'_, R>,
    record: &ZipRecord,
    raw: &[u8],
    max_bytes: u64,
) -> Result<(), DecompressError> {
    check_zip_file_type(entry.unix_mode().unwrap_or_default())?;
    validate_zip_member_path(entry.name_raw())?;
    if entry.enclosed_name().is_none() {
        return Err(DecompressError::Flagged {
            flag: StreamFlag::ZipPathTraversal,
            reason: "ZIP entry path failed the enclosed-name check".to_owned(),
        });
    }
    if entry.name_raw() != record.header.name(raw)
        || entry.compression() != record.header.method
        || entry.compressed_size() != record.compressed
        || entry.data_start() != u64::try_from(record.header.data_start).ok()
        || entry.crc32() != record.crc
    {
        return Err(zip_corrupt());
    }
    verify_zip_decoded_size(record, entry.size(), max_bytes)
}

fn verify_zip_decoded_size(
    record: &ZipRecord,
    declared: u64,
    max_bytes: u64,
) -> Result<(), DecompressError> {
    let decoded = record.decoded_len;
    if declared > max_bytes || decoded > declared {
        return Err(zip_bomb_size(max_bytes));
    }
    if decoded != declared {
        return Err(zip_corrupt());
    }
    Ok(())
}

fn map_zip_error(err: zip::result::ZipError, max_bytes: u64) -> DecompressError {
    use zip::result::ZipError;
    match err {
        ZipError::UnsupportedArchive(msg) if msg == ZipError::PASSWORD_REQUIRED => zip_encrypted(),
        ZipError::InvalidPassword => zip_encrypted(),
        ZipError::CompressionMethodNotSupported(method) => DecompressError::Flagged {
            flag: StreamFlag::ZipUnsupportedMethod,
            reason: format!("unsupported zip compression method {method}"),
        },
        ZipError::DecompressedSizeLimitExceeded { .. } => zip_bomb_size(max_bytes),
        other => {
            DecompressError::CorruptStream(format!("invalid or truncated zip archive: {other}"))
        }
    }
}

enum StreamState {
    Classifying(Vec<u8>),
    Plain(MemberInspector),
    Gzip(Box<GzipStreamDecoder>),
    Bzip2(Box<Bzip2StreamDecoder>),
    Zip(Box<ZipStreamDecoder>),
}

/// Bounded streaming analyzer for plain text, compressed streams, and archives.
pub struct StreamAnalyzer {
    state: StreamState,
    max_decompressed_bytes: u64,
}

impl StreamAnalyzer {
    /// Creates an analyzer with an upper bound on decoded bytes.
    #[must_use]
    pub const fn new(max_decompressed_bytes: u64) -> Self {
        Self {
            state: StreamState::Classifying(Vec::new()),
            max_decompressed_bytes,
        }
    }

    fn classify(&mut self, initial: &[u8]) {
        self.state = if initial.starts_with(&GZIP_MAGIC) {
            StreamState::Gzip(Box::new(GzipStreamDecoder::new()))
        } else if initial.starts_with(&BZIP2_MAGIC)
            && initial
                .get(3)
                .is_none_or(|byte| matches!(byte, b'1'..=b'9'))
        {
            StreamState::Bzip2(Box::new(Bzip2StreamDecoder::new()))
        } else if [ZIP_LOCAL_HEADER_MAGIC, ZIP_EOCD_MAGIC, ZIP_SPANNED_MAGIC]
            .iter()
            .any(|magic| initial.starts_with(magic))
        {
            StreamState::Zip(Box::new(ZipStreamDecoder::new()))
        } else {
            StreamState::Plain(MemberInspector::new(StreamFlag::StreamTooLarge))
        };
    }

    /// Feeds the next wire chunk into the analyzer.
    ///
    /// # Errors
    /// Returns [`DecompressError`] when a chunk violates archive or byte-limit policy.
    pub fn feed_chunk(&mut self, chunk: &[u8]) -> Result<(), DecompressError> {
        if let StreamState::Classifying(buf) = &mut self.state {
            let take = chunk.len().min(4 - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() < 4 {
                return Ok(());
            }
            let initial = std::mem::take(buf);
            self.classify(&initial);
            self.feed_classified(&initial)?;
            return self.feed_classified(&chunk[take..]);
        }
        self.feed_classified(chunk)
    }

    fn feed_classified(&mut self, chunk: &[u8]) -> Result<(), DecompressError> {
        let max_bytes = self.max_decompressed_bytes;
        match &mut self.state {
            StreamState::Classifying(_) => Ok(()),
            StreamState::Plain(inspector) => inspector.push(chunk, max_bytes),
            StreamState::Gzip(dec) => dec.feed(chunk, max_bytes),
            StreamState::Bzip2(dec) => dec.feed(chunk, max_bytes),
            StreamState::Zip(dec) => dec.feed(chunk, max_bytes),
        }
    }

    /// Finalizes stream analysis at EOF and verifies archive framing and checksums.
    ///
    /// # Errors
    /// Returns [`DecompressError`] if a payload is truncated, corrupt, or rejected by policy.
    pub fn finish(mut self) -> Result<AnalyzedStream, DecompressError> {
        let max_bytes = self.max_decompressed_bytes;
        if let StreamState::Classifying(buf) = &mut self.state {
            let initial = std::mem::take(buf);
            self.classify(&initial);
            self.feed_classified(&initial)?;
        }
        match self.state {
            StreamState::Classifying(_) => {
                Ok(AnalyzedStream::new(ArchiveKind::Plain, vec![Vec::new()]))
            }
            StreamState::Plain(inspector) => inspector.finish(ArchiveKind::Plain),
            StreamState::Gzip(dec) => dec.finish(),
            StreamState::Bzip2(dec) => dec.finish(),
            StreamState::Zip(dec) => Ok(AnalyzedStream::new(
                ArchiveKind::Zip,
                dec.finish(max_bytes)?,
            )),
        }
    }
}

/// Screens HTTP headers and incrementally streams/analyzes `response` chunk-by-chunk, dropping
/// `response` (closing the TCP connection early mid-stream) as soon as any policy check fails.
///
/// # Errors
/// Returns [`DecompressError`] on header rejection, mid-stream bomb/binary/markup/ZIP-header
/// violation, archive corruption/truncation, or HTTP body transport failure.
pub async fn stream_and_analyze_response(
    mut response: reqwest::Response,
    max_decompressed_bytes: u64,
) -> Result<AnalyzedStream, DecompressError> {
    screen_response_headers(response.headers(), max_decompressed_bytes)?;
    let mut analyzer = StreamAnalyzer::new(max_decompressed_bytes);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| DecompressError::TransportRead(err.without_url().to_string()))?
    {
        analyzer.feed_chunk(&chunk)?;
    }
    analyzer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    use bzip2::write::BzEncoder;
    use flate2::{Compression, Crc, GzBuilder};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn build_gzip_with_all_header_flags(payload: &[u8]) -> TestResult<Vec<u8>> {
        let mut raw_deflate = Vec::new();
        {
            let mut enc = flate2::write::DeflateEncoder::new(&mut raw_deflate, Compression::fast());
            enc.write_all(payload)?;
            enc.finish()?;
        }
        let mut hdr = vec![
            0x1f,
            0x8b,
            0x08,
            GZ_FHCRC | GZ_FEXTRA | GZ_FNAME | GZ_FCOMMENT,
            0,
            0,
            0,
            0,
            0,
            0x03,
        ];
        hdr.extend_from_slice(&4u16.to_le_bytes());
        hdr.extend_from_slice(b"ABCD");
        hdr.extend_from_slice(b"feed-list.txt\0");
        hdr.extend_from_slice(b"synthetic comment\0");
        let mut hcrc = Crc::new();
        hcrc.update(&hdr);
        let crc16 = u16::try_from(hcrc.sum() & 0xffff)?;
        hdr.extend_from_slice(&crc16.to_le_bytes());

        let mut body_crc = Crc::new();
        body_crc.update(payload);
        let mut out = hdr;
        out.extend_from_slice(&raw_deflate);
        out.extend_from_slice(&body_crc.sum().to_le_bytes());
        out.extend_from_slice(&body_crc.amount().to_le_bytes());
        Ok(out)
    }

    fn build_data_descriptor_zip(
        name: &str,
        payload: &[u8],
        method: u16,
        signed: bool,
    ) -> TestResult<Vec<u8>> {
        let mut data = Vec::new();
        if method == 8 {
            let mut enc = flate2::write::DeflateEncoder::new(&mut data, Compression::default());
            enc.write_all(payload)?;
            enc.finish()?;
        } else {
            data.extend_from_slice(payload);
        }
        let mut crc = Crc::new();
        crc.update(payload);
        let crc_val = crc.sum();
        let comp_len = u32::try_from(data.len())?;
        let uncomp_len = u32::try_from(payload.len())?;
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())?;

        let mut zip = Vec::new();
        // Local File Header with flags = 0x0008 and zeroed crc/sizes
        zip.extend_from_slice(&ZIP_LOCAL_HEADER_MAGIC);
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0x0008u16.to_le_bytes());
        zip.extend_from_slice(&method.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&name_len.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name_bytes);
        zip.extend_from_slice(&data);
        if signed {
            zip.extend_from_slice(&ZIP_SPANNED_MAGIC);
        }
        zip.extend_from_slice(&crc_val.to_le_bytes());
        zip.extend_from_slice(&comp_len.to_le_bytes());
        zip.extend_from_slice(&uncomp_len.to_le_bytes());

        let cd_offset = u32::try_from(zip.len())?;
        // Central Directory File Header
        zip.extend_from_slice(&ZIP_CENTRAL_DIR_MAGIC);
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0x0008u16.to_le_bytes());
        zip.extend_from_slice(&method.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc_val.to_le_bytes());
        zip.extend_from_slice(&comp_len.to_le_bytes());
        zip.extend_from_slice(&uncomp_len.to_le_bytes());
        zip.extend_from_slice(&name_len.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(name_bytes);
        let cd_size = u32::try_from(zip.len())? - cd_offset;

        // End of Central Directory
        zip.extend_from_slice(&ZIP_EOCD_MAGIC);
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        Ok(zip)
    }

    #[test]
    fn screens_content_type_and_content_length_headers_deterministically() -> TestResult {
        use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderValue};

        for bad_ct in [
            "image/png",
            "video/mp4",
            "audio/mpeg",
            "font/woff2",
            "text/html",
            "application/pdf",
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/x-msdownload",
            "application/x-executable",
            "application/x-dosexec",
            "application/vnd.microsoft.portable-executable",
            "application/x-elf",
            "application/x-sqlite3",
            "application/x-7z-compressed",
            "application/x-rar-compressed",
            "application/x-xz",
            "application/zstd",
            "application/wasm",
        ] {
            let mut h = HeaderMap::new();
            h.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(&format!("{bad_ct}; charset=binary"))?,
            );
            let err = screen_response_headers(&h, 65_536).expect_err("bad ct rejected");
            assert_eq!(err.flag(), Some(StreamFlag::UnwantedContentType));
            assert!(err.to_string().contains("[FLAG:UNWANTED_CONTENT_TYPE]"));
        }

        let mut h = HeaderMap::new();
        h.append(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        h.append(
            CONTENT_TYPE,
            HeaderValue::from_static("Text/HTML; charset=UTF-8"),
        );
        assert_eq!(
            screen_response_headers(&h, 65_536)
                .err()
                .and_then(|error| error.flag()),
            Some(StreamFlag::UnwantedContentType)
        );

        for good_ct in [
            "text/plain; charset=utf-8",
            "text/csv",
            "application/json",
            "application/x-ndjson",
            "application/octet-stream",
            "application/zip",
            "application/x-zip-compressed",
            "application/gzip",
            "application/x-gzip",
            "application/bzip2",
            "application/x-bzip2",
            "application/csv",
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_static(good_ct));
            h.insert(CONTENT_LENGTH, HeaderValue::from_static("65536"));
            assert!(screen_response_headers(&h, 65_536).is_ok(), "{good_ct}");
        }

        for huge_cl in ["65537", "99999999999999999999999999999"] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_LENGTH, HeaderValue::from_static(huge_cl));
            let err = screen_response_headers(&h, 65_536).expect_err("huge cl");
            assert_eq!(err.flag(), Some(StreamFlag::ContentLengthTooLarge));
            assert!(err.to_string().contains("[FLAG:CONTENT_LENGTH_TOO_LARGE]"));
        }
        Ok(())
    }

    #[test]
    fn decodes_multimember_gzip_all_flags_and_multistream_bzip2_byte_by_byte() -> TestResult {
        let rpz = b"rpz-stream.example.com\nplain-stream";
        let plain = b".example.org\n";

        let m1 = build_gzip_with_all_header_flags(rpz)?;
        let mut m2_enc = GzBuilder::new()
            .filename("part2.txt")
            .comment("part2")
            .write(Vec::new(), Compression::default());
        m2_enc.write_all(plain)?;
        let mut concat_gzip = m1.clone();
        concat_gzip.extend_from_slice(&m2_enc.finish()?);

        let mut gzip_decoder = StreamAnalyzer::new(65_536);
        for byte in &concat_gzip {
            gzip_decoder.feed_chunk(&[*byte])?;
        }
        let gzip_result = gzip_decoder.finish()?;
        assert_eq!(gzip_result.kind, ArchiveKind::Gzip);
        assert_eq!(gzip_result.members.len(), 1);
        let gz_parsed = crate::parsers::parse_analyzed_stream(
            &gzip_result,
            crate::parsers::ParserMode::Auto,
            None,
        )?;
        assert!(gz_parsed.exact_domains.contains("rpz-stream.example.com"));
        assert!(gz_parsed.exact_domains.contains("plain-stream.example.org"));

        // Corrupt FHCRC, corrupt body CRC32, and trailing garbage must fail with CORRUPT_OR_TRUNCATED_ARCHIVE.
        let mut mutated_header_crc = m1.clone();
        let hcrc_idx = 10 + 2 + 4 + b"feed-list.txt\0".len() + b"synthetic comment\0".len();
        mutated_header_crc[hcrc_idx] ^= 0xff;
        let mut mutated_trailer_crc = m1.clone();
        let len = mutated_trailer_crc.len();
        mutated_trailer_crc[len - 8] ^= 0xff;
        let mut trailing_garbage = m1;
        trailing_garbage.extend_from_slice(b"garbage");

        for corrupt in [mutated_header_crc, mutated_trailer_crc, trailing_garbage] {
            let mut a = StreamAnalyzer::new(65_536);
            let res = a.feed_chunk(&corrupt).and_then(|()| a.finish().map(|_| ()));
            assert_eq!(
                res.expect_err("corrupt gz").flag(),
                Some(StreamFlag::CorruptOrTruncatedArchive)
            );
        }

        let mut bz1 = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz1.write_all(b"*.cd-bz2.example.net\ndom-bz2")?;
        let mut bz2_enc = BzEncoder::new(Vec::new(), bzip2::Compression::default());
        bz2_enc.write_all(b".example.test\n")?;
        let mut concat_bzip2 = bz1.finish()?;
        concat_bzip2.extend_from_slice(&bz2_enc.finish()?);

        let mut bzip2_decoder = StreamAnalyzer::new(65_536);
        for chunk in concat_bzip2.chunks(3) {
            bzip2_decoder.feed_chunk(chunk)?;
        }
        let bzip2_result = bzip2_decoder.finish()?;
        let bz_parsed = crate::parsers::parse_analyzed_stream(
            &bzip2_result,
            crate::parsers::ParserMode::Auto,
            None,
        )?;
        assert!(bz_parsed.wildcard_domains.contains("cd-bz2.example.net"));
        assert!(bz_parsed.exact_domains.contains("dom-bz2.example.test"));
        Ok(())
    }

    #[test]
    fn enforces_zip_data_descriptor_crc_and_path_traversal() -> TestResult {
        let dd_zip = build_data_descriptor_zip(
            "lists/streamed.txt",
            b"dd1.example.com\ndd2.example.org\n",
            8,
            true,
        )?;
        let mut dd_analyzer = StreamAnalyzer::new(65_536);
        for chunk in dd_zip.chunks(7) {
            dd_analyzer.feed_chunk(chunk)?;
        }
        let dd_out = dd_analyzer.finish()?;
        assert_eq!(
            dd_out.into_combined_bytes(),
            b"dd1.example.com\ndd2.example.org\n"
        );

        let mut bad_crc_zip = dd_zip;
        let eocd_pos = bad_crc_zip.len() - 22;
        let cd_off = usize::try_from(u32::from_le_bytes([
            bad_crc_zip[eocd_pos + 16],
            bad_crc_zip[eocd_pos + 17],
            bad_crc_zip[eocd_pos + 18],
            bad_crc_zip[eocd_pos + 19],
        ]))?;
        bad_crc_zip[cd_off + 16] ^= 0xff;
        let mut crc_a = StreamAnalyzer::new(65_536);
        assert_eq!(
            crc_a
                .feed_chunk(&bad_crc_zip)
                .expect_err("CRC mismatch before EOF")
                .flag(),
            Some(StreamFlag::CorruptOrTruncatedArchive)
        );

        for good_path in ["feed.txt", "lists/", "lists/part-1.txt", "a/b/c.dat"] {
            assert!(validate_zip_member_path(good_path.as_bytes()).is_ok());
        }
        for bad_path in [
            "../../etc/passwd",
            "lists/../../etc/passwd",
            "..\\..\\win.ini",
            "/etc/passwd",
            "\\etc\\passwd",
            "C:\\boot.ini",
            "C:evil.txt",
            "bad\0name.txt",
            "",
        ] {
            let err = validate_zip_member_path(bad_path.as_bytes()).expect_err("traversal");
            assert_eq!(err.flag(), Some(StreamFlag::ZipPathTraversal));
        }
        Ok(())
    }

    #[test]
    fn streams_zip_with_signed_and_unsigned_descriptors() -> TestResult {
        let text = b"example.test\n";
        for method in [0, 8] {
            for signed in [false, true] {
                let zip = build_data_descriptor_zip("domains.txt", text, method, signed)?;
                let mut analyzer = StreamAnalyzer::new(4096);
                for byte in &zip {
                    analyzer.feed_chunk(std::slice::from_ref(byte))?;
                }
                assert_eq!(analyzer.finish()?.into_combined_bytes(), text);
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_zip_ratio_bombs_before_reading_the_footer() -> TestResult {
        let payload = vec![b'a'; 250_000];
        let bytes = build_data_descriptor_zip("domains.txt", &payload, 8, true)?;
        let mut analyzer = StreamAnalyzer::new(1_000_000);
        let footer = bytes.len() - 22;
        let central = usize::try_from(zip_u32(&bytes[footer + 16..]))?;
        let wire_size = u64::from(zip_u32(&bytes[central + 20..]));
        assert!(u64::try_from(payload.len())? > wire_size * ZIP_RATIO_LIMIT);
        let error = analyzer
            .feed_chunk(&bytes[..central])
            .expect_err("ZIP compression ratio");
        assert_eq!(error.flag(), Some(StreamFlag::ZipBombSize));
        assert!(error.to_string().contains("expansion"));
        Ok(())
    }

    #[test]
    fn enforces_zip_realtime_flags_spoofed_sizes_and_empty_archive() -> TestResult {
        let base_zip = build_data_descriptor_zip("feed.txt", b"ok.example.com\n", 8, true)?;
        let mut enc_zip = base_zip.clone();
        enc_zip[6] = 0x01;
        let mut m99_zip = base_zip.clone();
        m99_zip[8] = 99;
        m99_zip[9] = 0;
        let mut huge_hdr_zip = base_zip;
        huge_hdr_zip[6] = 0;
        huge_hdr_zip[22..26].copy_from_slice(&100_000u32.to_le_bytes());

        for (mutated, expected_flag) in [
            (enc_zip, StreamFlag::ZipEncrypted),
            (m99_zip, StreamFlag::ZipUnsupportedMethod),
            (huge_hdr_zip, StreamFlag::ZipBombSize),
        ] {
            let mut a = StreamAnalyzer::new(1024);
            let err = a
                .feed_chunk(&mutated[..45])
                .expect_err("must abort on first header chunk");
            assert_eq!(err.flag(), Some(expected_flag));
        }

        let big_payload = b"spoof.example.com\n".repeat(120);
        let mut spoof_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut spoof_cursor);
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("tiny.txt", opts)?;
            zw.write_all(&big_payload)?;
            zw.finish()?;
        }
        let mut spoof_zip = spoof_cursor.into_inner();
        spoof_zip[22..26].copy_from_slice(&16u32.to_le_bytes());
        let spoof_eocd = spoof_zip.len() - 22;
        let spoof_cd = usize::try_from(u32::from_le_bytes([
            spoof_zip[spoof_eocd + 16],
            spoof_zip[spoof_eocd + 17],
            spoof_zip[spoof_eocd + 18],
            spoof_zip[spoof_eocd + 19],
        ]))?;
        spoof_zip[spoof_cd + 24..spoof_cd + 28].copy_from_slice(&16u32.to_le_bytes());
        let mut spoof_a = StreamAnalyzer::new(512);
        let mut rejected_before_footer = false;
        for chunk in spoof_zip[..spoof_cd].chunks(7) {
            if let Err(error) = spoof_a.feed_chunk(chunk) {
                assert_eq!(error.flag(), Some(StreamFlag::ZipBombSize));
                rejected_before_footer = true;
                break;
            }
        }
        assert!(rejected_before_footer);

        let mut dir_only_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut dir_only_cursor);
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            zw.add_directory("lists/", opts)?;
            zw.finish()?;
        }
        let mut empty_a = StreamAnalyzer::new(4096);
        empty_a.feed_chunk(&dir_only_cursor.into_inner())?;
        assert_eq!(
            empty_a.finish().expect_err("empty").flag(),
            Some(StreamFlag::EmptyArchive)
        );
        Ok(())
    }
    fn tar_fixture(entries: &[(&[u8], u8, &[u8])], ustar: bool) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(name, kind, data) in entries {
            let mut header = [0u8; TAR_BLOCK];
            header[..name.len()].copy_from_slice(name);
            header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
            header[148..156].fill(b' ');
            header[156] = kind;
            if ustar {
                header[257..263].copy_from_slice(b"ustar\0");
            }
            let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(data);
            tar.resize(tar.len().next_multiple_of(TAR_BLOCK), 0);
        }
        tar.resize(tar.len() + 2 * TAR_BLOCK, 0);
        tar
    }

    fn analyze_fixture(bytes: &[u8], limit: u64) -> Result<AnalyzedStream, DecompressError> {
        let mut analyzer = StreamAnalyzer::new(limit);
        for chunk in bytes.chunks(17) {
            analyzer.feed_chunk(chunk)?;
        }
        analyzer.finish()
    }

    fn archive_variants(bytes: &[u8]) -> TestResult<[Vec<u8>; 3]> {
        let mut gz = GzBuilder::new().write(Vec::new(), Compression::fast());
        let mut bz = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        gz.write_all(bytes)?;
        bz.write_all(bytes)?;
        Ok([bytes.to_vec(), gz.finish()?, bz.finish()?])
    }

    #[test]
    fn ignores_tar_documentation_without_bypassing_archive_safety() -> TestResult {
        let docs = [
            (
                b"category/Usage".as_slice(),
                b'0',
                b"metadata.example.test\n".as_slice(),
            ),
            (b"README.md", b'0', b"<html>metadata</html>"),
            (b"category/LICENSE", b'0', b"licensed.example.test\n"),
            (b"category/Copyright", b'0', b"copyright.example.test\n"),
            (b"CaTeGoRiEs", b'0', b"categories.example.test\n"),
            (b"manual.PDF", b'0', b"%PDF-1.6\x00"),
            (b"manual.Doc", b'0', b"\xd0\xcf\x11\xe0\x00"),
            (
                b"category/notes.Docx",
                b'0',
                b"PK\x03\x04docx-binary-ignored\n",
            ),
        ];
        let tar = tar_fixture(
            &[
                docs.as_slice(),
                &[
                    (b"category/domains", b'0', b"valid.example.test\n"),
                    (b"category/feed.txt", b'0', b"txt-member.example.com\n"),
                ],
            ]
            .concat(),
            true,
        );
        for bytes in archive_variants(&tar)? {
            let parsed = analyze_fixture(&bytes, 16_384)?;
            assert_eq!(parsed.tar_paths, ["category/domains", "category/feed.txt"]);
            assert_eq!(
                parsed.members,
                [
                    b"valid.example.test\n".to_vec(),
                    b"txt-member.example.com\n".to_vec()
                ]
            );
        }
        assert_eq!(
            analyze_fixture(&tar_fixture(&docs, true), 16_384)
                .expect_err("no list members")
                .flag(),
            Some(StreamFlag::EmptyArchive)
        );
        for (name, kind, expected) in [
            (b"../README".as_slice(), b'0', StreamFlag::ZipPathTraversal),
            (b"category/README", b'1', StreamFlag::TarUnsupportedEntry),
            (b"category/README", b'2', StreamFlag::TarUnsupportedEntry),
            (b"category/README", b'3', StreamFlag::TarUnsupportedEntry),
        ] {
            let bytes = tar_fixture(&[(name, kind, b"")], true);
            assert_eq!(
                analyze_fixture(&bytes, 4096)
                    .expect_err("unsafe metadata member")
                    .flag(),
                Some(expected)
            );
        }
        let large_doc = tar_fixture(&[(b"readme", b'0', &[0; 8192])], true);
        let [_, gzip, _] = archive_variants(&large_doc)?;
        assert_eq!(
            analyze_fixture(&gzip, 4096)
                .expect_err("documentation counts against size budget")
                .flag(),
            Some(StreamFlag::DecompressedTooLarge)
        );
        Ok(())
    }

    #[test]
    fn reads_posix_and_ustar_files_and_rejects_unsafe_members() -> TestResult {
        let feed = b"file.example.com\n";
        for ustar in [false, true] {
            let tar = tar_fixture(&[(b"lists/", b'5', b""), (b"lists/one", b'0', feed)], ustar);
            for bytes in archive_variants(&tar)? {
                let parsed = analyze_fixture(&bytes, 4096)?;
                assert_eq!(parsed.kind, ArchiveKind::Tar);
                assert_eq!(parsed.members, [feed.to_vec()]);
            }
        }
        for (name, typ, data, flag) in [
            (
                b"../outside".as_slice(),
                b'0',
                feed.as_slice(),
                StreamFlag::ZipPathTraversal,
            ),
            (b"/outside", b'0', feed, StreamFlag::ZipPathTraversal),
            (b"link", b'1', b"", StreamFlag::TarUnsupportedEntry),
            (b"link", b'2', b"", StreamFlag::TarUnsupportedEntry),
            (b"device", b'3', b"", StreamFlag::TarUnsupportedEntry),
            (b"binary", b'0', b"\x7fELF\x00", StreamFlag::UnwantedBinary),
        ] {
            for bytes in archive_variants(&tar_fixture(&[(name, typ, data)], true))? {
                assert_eq!(
                    analyze_fixture(&bytes, 4096)
                        .expect_err("unsafe TAR")
                        .flag(),
                    Some(flag)
                );
            }
        }
        let mut tar = tar_fixture(&[(b"feed", b'0', feed)], true);
        tar.truncate(tar.len() - 1);
        assert_eq!(
            analyze_fixture(&tar, 4096).expect_err("truncated").flag(),
            Some(StreamFlag::CorruptOrTruncatedArchive)
        );
        // Multi-category UT1-style archives exceed MAX_ZIP_ENTRIES (64) due to per-category
        // folders and documentation files, and must ingest cleanly up to MAX_TAR_ENTRIES.
        let mut multi_cat_entries: Vec<(&[u8], u8, &[u8])> = Vec::with_capacity(100);
        let cat_dirs: Vec<String> = (0..25).map(|i| format!("cat-{i:02}/")).collect();
        let cat_domains: Vec<String> = (0..25).map(|i| format!("cat-{i:02}/domains")).collect();
        let cat_usages: Vec<String> = (0..25).map(|i| format!("cat-{i:02}/usage")).collect();
        let cat_readmes: Vec<String> = (0..25).map(|i| format!("cat-{i:02}/README")).collect();
        let cat_payloads: Vec<String> = (0..25)
            .map(|i| format!("cat-{i:02}.example.test\n"))
            .collect();
        for i in 0..25 {
            multi_cat_entries.push((cat_dirs[i].as_bytes(), b'5', b""));
            multi_cat_entries.push((cat_domains[i].as_bytes(), b'0', cat_payloads[i].as_bytes()));
            multi_cat_entries.push((cat_usages[i].as_bytes(), b'0', b".name fr: ignored\n"));
            multi_cat_entries.push((cat_readmes[i].as_bytes(), b'0', b"README metadata\n"));
        }
        assert!(multi_cat_entries.len() > MAX_ZIP_ENTRIES);
        let [_, multi_gz, _] = archive_variants(&tar_fixture(&multi_cat_entries, false))?;
        let multi_analyzed = analyze_fixture(&multi_gz, 512 * 1024)?;
        assert_eq!(multi_analyzed.members.len(), 25);

        let many = vec![(b"file".as_slice(), b'0', b"".as_slice()); MAX_TAR_ENTRIES + 1];
        let bytes = tar_fixture(&many, true);
        assert_eq!(
            analyze_fixture(&bytes, 2 * 1024 * 1024)
                .expect_err("entries")
                .flag(),
            Some(StreamFlag::ZipTooManyEntries)
        );
        let [_, gzip, bzip] = archive_variants(&bytes)?;
        for compressed in [gzip, bzip] {
            assert_eq!(
                analyze_fixture(&compressed, 1024).expect_err("size").flag(),
                Some(StreamFlag::DecompressedTooLarge)
            );
        }
        Ok(())
    }

    #[test]
    fn explicitly_rejects_xz_and_zstandard_archives() {
        for (bytes, kind) in [
            (b"\xfd7zXZ\0".as_slice(), "XZ"),
            (b"\x28\xb5\x2f\xfd", "ZSTD"),
        ] {
            let error = analyze_fixture(bytes, 4096).expect_err("unsupported archive");
            assert_eq!(error.flag(), Some(StreamFlag::NestedArchive));
            assert!(error.to_string().contains(kind));
        }
    }

    #[test]
    fn caps_gzip_and_bzip2_member_counts_even_for_empty_members() -> TestResult {
        let [_, gz, bz] = archive_variants(b"")?;
        for member in [gz, bz] {
            assert!(analyze_fixture(&member.repeat(MAX_STREAM_MEMBERS), 65_536).is_ok());
            assert_eq!(
                analyze_fixture(&member.repeat(MAX_STREAM_MEMBERS + 1), 65_536)
                    .expect_err("member cap")
                    .flag(),
                Some(StreamFlag::TooManyStreamMembers)
            );
        }
        Ok(())
    }

    #[test]
    fn validates_transcoded_bom_text_before_binary_and_markup_checks() -> TestResult {
        for (width, little, bom) in [
            (2, true, vec![0xff, 0xfe]),
            (2, false, vec![0xfe, 0xff]),
            (4, true, vec![0xff, 0xfe, 0, 0]),
            (4, false, vec![0, 0, 0xfe, 0xff]),
        ] {
            let encode = |text: &str| {
                let mut bytes = bom.clone();
                for ch in text.encode_utf16() {
                    if width == 2 {
                        bytes.extend(if little {
                            ch.to_le_bytes()
                        } else {
                            ch.to_be_bytes()
                        });
                    } else {
                        let ch = u32::from(ch);
                        bytes.extend(if little {
                            ch.to_le_bytes()
                        } else {
                            ch.to_be_bytes()
                        });
                    }
                }
                bytes
            };
            let payload = encode("wide.example.org\rsecond.example.net");
            for bytes in archive_variants(&payload)? {
                let parsed = analyze_fixture(&bytes, 4096)?;
                let result = crate::parsers::parse_analyzed_stream(
                    &parsed,
                    crate::parsers::ParserMode::Auto,
                    None,
                )?;
                assert_eq!(result.exact_count, 2);
            }
            assert_eq!(
                analyze_fixture(&encode("<html>error"), 4096)
                    .expect_err("markup")
                    .flag(),
                Some(StreamFlag::HtmlOrMarkup)
            );
            assert_eq!(
                analyze_fixture(&encode("nul\0.example.org"), 4096)
                    .expect_err("NUL")
                    .flag(),
                Some(StreamFlag::UnwantedBinary)
            );
        }
        Ok(())
    }
    #[test]
    fn tar_path_selection_uses_validated_pax_paths() -> TestResult {
        use crate::parsers::{ParserMode, parse_analyzed_stream};
        let pax = |path: &str| {
            let field = format!(" path={path}\n");
            let mut len = field.len() + 1;
            while len != field.len() + len.to_string().len() {
                len = field.len() + len.to_string().len();
            }
            format!("{len}{field}").into_bytes()
        };
        let override_path = pax("chosen/domains.txt");
        let tar = tar_fixture(
            &[
                (b"PaxHeader", b'x', &override_path),
                (b"first", b'0', b"chosen.example.org\n"),
                (b"chosen-other/domains.txt", b'0', b"other.example.org\n"),
            ],
            true,
        );
        let analyzed = analyze_fixture(&tar, 8192)?;
        for config in [
            r#"{"archive_path_prefix":"chosen"}"#,
            r#"{"tar_member":"chosen/domains.txt"}"#,
        ] {
            let result = parse_analyzed_stream(&analyzed, ParserMode::Auto, Some(config))?;
            assert_eq!(result.exact_count, 1);
            assert!(result.exact_domains.contains("chosen.example.org"));
        }
        assert!(
            parse_analyzed_stream(
                &analyzed,
                ParserMode::Auto,
                Some(r#"{"tar_member":"missing"}"#)
            )
            .is_err()
        );
        let bad_path = pax("../outside");
        let bad_tar = tar_fixture(
            &[
                (b"PaxHeader", b'x', &bad_path),
                (b"first", b'0', b"safe.example.org"),
            ],
            true,
        );
        assert_eq!(
            analyze_fixture(&bad_tar, 4096)
                .expect_err("invalid PAX path")
                .flag(),
            Some(StreamFlag::ZipPathTraversal)
        );
        Ok(())
    }

    #[test]
    fn docx_zip_containers_and_metadata_members_follow_archive_policy() -> TestResult {
        use std::io::Write;
        use zip::CompressionMethod;
        use zip::write::SimpleFileOptions;

        let mut docx_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut docx_buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("[Content_Types].xml", opts)?;
            zw.write_all(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types/>")?;
            zw.start_file("word/document.xml", opts)?;
            zw.write_all(b"<w:document><w:p>docx.example.com</w:p></w:document>")?;
            zw.finish()?;
        }
        let err = analyze_fixture(&docx_buf.into_inner(), 65_536)
            .expect_err("docx XML payload must be rejected");
        assert_eq!(err.flag(), Some(StreamFlag::HtmlOrMarkup));

        let mut mixed_zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut mixed_zip_buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("README.md", opts)?;
            zw.write_all(b"<html>readme metadata</html>")?;
            zw.start_file("LICENSE", opts)?;
            zw.write_all(b"license.example.test\n")?;
            zw.start_file("domains.txt", opts)?;
            zw.write_all(b"zip-txt.example.com\n")?;
            zw.finish()?;
        }
        let ok = analyze_fixture(&mixed_zip_buf.into_inner(), 65_536)?;
        assert_eq!(ok.members, [b"zip-txt.example.com\n".to_vec()]);

        let mut docs_only_zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut docs_only_zip_buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("usage", opts)?;
            zw.write_all(b"usage.example.test\n")?;
            zw.finish()?;
        }
        assert_eq!(
            analyze_fixture(&docs_only_zip_buf.into_inner(), 65_536)
                .expect_err("metadata-only zip must fail EmptyArchive")
                .flag(),
            Some(StreamFlag::EmptyArchive)
        );
        Ok(())
    }
}
