//! Repository policy checks for the Cargo manifest, Rust sources, workflows, docs, and dashboard.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use oxc_allocator::Allocator;
use oxc_parser::{Parser, config::TokensParserConfig};
use oxc_span::SourceType;
use regex::Regex;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid policy regex")
}

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|e| panic!("{relative} must be readable: {e}"))
}

fn files_under(directory: &str, recursive: bool) -> Vec<PathBuf> {
    fn visit(directory: &Path, recursive: bool, files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("read policy directory") {
            let entry = entry.expect("read directory entry");
            let kind = entry.file_type().expect("read directory entry type");
            if kind.is_dir() && recursive {
                visit(&entry.path(), true, files);
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }

    let root = repo_path("");
    let mut files = Vec::new();
    visit(&root.join(directory), recursive, &mut files);
    for file in &mut files {
        *file = file
            .strip_prefix(&root)
            .expect("repository file")
            .to_owned();
    }
    files.sort();
    files
}

fn rust_files(directory: &str) -> impl Iterator<Item = PathBuf> {
    files_under(directory, true)
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
}

fn manifest_tokens(source: &str) -> Vec<&str> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r#"(?s)"""(?:\\.|.)*?""""{0,2}|'''.*?'''\x27{0,2}"#,
            r#"|"(?:\\.|[^"\\])*"|'[^']*'|\#[^\n]*|\n|[^\s\[\]{}.,="'#]+|[\[\]{}.,=]"#
        ))
    });
    TOKEN
        .find_iter(source)
        .map(|token| token.as_str())
        .filter(|token| !token.starts_with('#'))
        .collect()
}

fn toml_text(token: &str) -> String {
    if token.starts_with('"') {
        serde_json::from_str(token).unwrap_or_else(|_| token.to_owned())
    } else {
        token.trim_matches('\'').to_owned()
    }
}

fn value_end(tokens: &[&str], separators: &[&str]) -> usize {
    let mut depth = 0;
    for (index, token) in tokens.iter().enumerate() {
        if depth == 0 && separators.contains(token) {
            return index;
        }
        match *token {
            "[" | "{" | "(" => depth += 1,
            "]" | "}" | ")" => depth -= 1,
            token if token.starts_with('`') && token.ends_with("${") => depth += 1,
            token if token.starts_with('}') && token.ends_with('`') => depth -= 1,
            _ => (),
        }
    }
    tokens.len()
}

fn toml_path(tokens: &[&str]) -> impl Iterator<Item = String> {
    tokens
        .iter()
        .filter(|token| **token != ".")
        .map(|token| toml_text(token))
}

fn manifest_values<'a>(tokens: &'a [&'a str]) -> BTreeMap<Vec<String>, &'a [&'a str]> {
    fn insert_values<'a>(
        mut tokens: &'a [&'a str],
        prefix: &[String],
        separators: &[&str],
        values: &mut BTreeMap<Vec<String>, &'a [&'a str]>,
    ) {
        let mut prefix = prefix.to_vec();
        while let Some((first, rest)) = tokens.split_first() {
            if separators.contains(first) || *first == "\n" {
                tokens = rest;
            } else if *first == "[" {
                let end = rest
                    .iter()
                    .position(|token| *token == "\n")
                    .unwrap_or(rest.len());
                let header = &rest[..end];
                prefix = if header.first() == Some(&"[") {
                    vec!["[[".to_owned()]
                } else {
                    toml_path(&header[..header.len() - 1]).collect()
                };
                tokens = &rest[end..];
            } else {
                let equals = tokens
                    .iter()
                    .position(|token| *token == "=")
                    .expect("TOML assignment");
                let key: Vec<_> = prefix
                    .iter()
                    .cloned()
                    .chain(toml_path(&tokens[..equals]))
                    .collect();
                let tail = &tokens[equals + 1..];
                let end = value_end(tail, separators);
                let value = &tail[..end];
                values.insert(key.clone(), value);
                if let ["{", fields @ .., "}"] = value {
                    insert_values(fields, &key, &[","], values);
                }
                tokens = &tail[end..];
            }
        }
    }

    let mut values = BTreeMap::new();
    insert_values(tokens, &[], &["\n"], &mut values);
    values
}

fn manifest_policy(source: &str) -> Vec<String> {
    let tokens = manifest_tokens(source);
    let values = manifest_values(&tokens);
    let get = |path: &[&str]| {
        values
            .get(&path.iter().map(ToString::to_string).collect::<Vec<_>>())
            .copied()
    };
    let level = |value: Option<&[&str]>| match value {
        Some([token]) => toml_text(token),
        _ => String::new(),
    };
    let lint_level = |lint| {
        level(get(&["lints", "clippy", lint, "level"]).or_else(|| get(&["lints", "clippy", lint])))
    };
    let mut violations = Vec::new();
    if level(get(&["package", "edition"])) != "2024" {
        violations.push("package.edition must be 2024".to_owned());
    }
    if get(&["package", "rust-version"]).is_some() {
        violations.push("package.rust-version must be absent".to_owned());
    }
    if level(
        get(&["lints", "rust", "unsafe_code", "level"])
            .or_else(|| get(&["lints", "rust", "unsafe_code"])),
    ) != "forbid"
    {
        violations.push("lints.rust.unsafe_code must be forbid".to_owned());
    }
    if level(
        get(&["lints", "rust", "missing_docs", "level"])
            .or_else(|| get(&["lints", "rust", "missing_docs"])),
    ) != "warn"
    {
        violations.push("lints.rust.missing_docs must be warn".to_owned());
    }
    for (lint, priority) in [("all", "-2"), ("pedantic", "-1")] {
        if lint_level(lint) != "warn" {
            violations.push(format!("lints.clippy.{lint} must be warn"));
        }
        if level(get(&["lints", "clippy", lint, "priority"])) != priority {
            violations.push(format!("lints.clippy.{lint} must have priority {priority}"));
        }
    }
    for key in values.keys() {
        if let [lints, clippy, lint] | [lints, clippy, lint, _] = key.as_slice()
            && lints == "lints"
            && clippy == "clippy"
            && (key.len() == 3 || get(&["lints", "clippy", lint]).is_none())
            && lint_level(lint) == "allow"
        {
            violations.push(format!("lints.clippy.{lint} must not be allow"));
        }
    }
    for dependency in FORBIDDEN_CRATES {
        if values.keys().any(|path| {
            path.windows(2)
                .any(|pair| pair[0].ends_with("dependencies") && pair[1] == dependency)
        }) {
            violations.push(format!("forbidden Cargo dependency {dependency}"));
        }
    }
    let features = |dependency| -> BTreeSet<_> {
        get(&["dependencies", dependency, "features"])
            .into_iter()
            .flatten()
            .map(|token| toml_text(token))
            .collect()
    };
    let backends = ["sqlx-sqlite", "sqlx-postgres", "sqlx-mysql"];
    let orm = features("sea-orm");
    let schema = features("sea-schema");
    for (dependency, configured, required) in [
        ("sea-orm", &orm, ["with-time", "schema-sync"]),
        ("sea-schema", &schema, ["discovery", "probe"]),
    ] {
        if get(&["dependencies", dependency, "default-features"]) != Some(&["false"][..]) {
            violations.push(format!("{dependency} must set default-features = false"));
        }
        for feature in backends.into_iter().chain(required) {
            if !configured.contains(feature) {
                violations.push(format!("{dependency} is missing {feature}"));
            }
        }
    }
    for (configured, other, name) in [(&orm, &schema, "sea-schema"), (&schema, &orm, "sea-orm")] {
        for feature in configured
            .difference(other)
            .filter(|feature| feature.starts_with("sqlx-"))
        {
            violations.push(format!("{name} is missing {feature}"));
        }
    }
    if get(&["dependencies", "time", "features"])
        .into_iter()
        .flatten()
        .any(|token| toml_text(token) == "local-offset")
    {
        violations.push("time feature local-offset is forbidden".to_owned());
    }
    violations
}

#[test]
fn cargo_manifest_enforces_ecosystem_policy() {
    let violations = manifest_policy(&read("Cargo.toml"));
    assert_eq!(violations, [] as [String; 0], "{}", violations.join("\n"));
}

#[test]
fn manifest_policy_rejects_drift() {
    let manifest = r#"
        [package]
        edition = '2024' # A comment is not a key.
        [lints.rust]
        unsafe_code = "forbid"
        missing_docs = "warn"
        [lints.clippy]
        all = { priority = -2, level = 'warn' }
        pedantic = { level = "warn", priority = -1 }
        [dependencies.sea-orm]
        default-features = false
        features = ["sqlx-sqlite", # Keep database support in sync.
            "sqlx-postgres", 'sqlx-mysql', 'with-time', 'schema-sync']
        [dependencies]
        sea-schema = { default-features = false, features = ['sqlx-postgres', 'sqlx-sqlite', 'sqlx-mysql', 'discovery', 'probe'] }
    "#;
    assert_eq!(manifest_policy(manifest), [] as [String; 0]);
    for (before, after, diagnostic) in [
        ("'2024'", "'2021'", "package.edition"),
        (
            "'2024'",
            "'2024'\nrust-version = '1.95'",
            "package.rust-version",
        ),
        ("forbid", "warn", "unsafe_code"),
        (
            "missing_docs = \"warn\"",
            "missing_docs = \"allow\"",
            "missing_docs",
        ),
        ("level = 'warn'", "level = 'allow'", "clippy.all"),
        ("priority = -2", "priority = 0", "clippy.all"),
        ("priority = -1", "priority = 0", "clippy.pedantic"),
        (
            "level = \"warn\", priority = -1",
            "level = \"deny\", priority = -1",
            "clippy.pedantic",
        ),
        (
            "[dependencies.sea-orm]",
            "needless_pass_by_value.level = 'allow'\n[dependencies.sea-orm]",
            "clippy.needless_pass_by_value",
        ),
        ("'sqlx-sqlite'", "'with-uuid'", "missing sqlx-sqlite"),
        ("'sqlx-mysql', ", "", "missing sqlx-mysql"),
        (
            "default-features = false",
            "default-features = true",
            "default-features = false",
        ),
        ("'with-time', ", "", "missing with-time"),
        (", 'schema-sync'", "", "missing schema-sync"),
        ("'discovery', ", "", "missing discovery"),
        (", 'probe'", "", "missing probe"),
    ] {
        let violations = manifest_policy(&manifest.replace(before, after));
        assert!(
            violations.iter().any(|error| error.contains(diagnostic)),
            "{violations:?}"
        );
    }
}

struct RustSource<'a> {
    code: String,
    strings: Vec<(Range<usize>, &'a str)>,
}

fn quoted_end(bytes: &[u8], quote: u8) -> usize {
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            byte if byte == quote => return index + 1,
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    bytes.len()
}

fn block_comment_end(bytes: &[u8]) -> usize {
    let mut depth = 1;
    let mut index = 2;
    while depth > 0 && index + 1 < bytes.len() {
        match &bytes[index..index + 2] {
            b"/*" => {
                depth += 1;
                index += 2;
            }
            b"*/" => {
                depth -= 1;
                index += 2;
            }
            _ => index += 1,
        }
    }
    if depth == 0 { index } else { bytes.len() }
}

fn rust_source(source: &str) -> RustSource<'_> {
    static RAW_OPENING: LazyLock<Regex> = LazyLock::new(|| regex(r#"^(?:br|cr|r)(#*)""#));
    static CHARACTER: LazyLock<Regex> =
        LazyLock::new(|| regex(r"^'(?:[^'\\\r\n]|\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|.))'"));
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut strings = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let tail = &bytes[index..];
        let mut content = None;
        let length = match tail {
            [b'/', b'/', ..] => tail
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap_or(tail.len()),
            [b'/', b'*', ..] => block_comment_end(tail),
            [b'"', ..] => {
                let end = quoted_end(tail, b'"');
                content = Some(1..end.saturating_sub(1).max(1));
                end
            }
            [b'\'', ..] => CHARACTER.find(&source[index..]).map_or(0, |m| m.end()),
            [b'r' | b'b' | b'c', ..]
                if index == 0
                    || !matches!(bytes[index - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | 128..=255) =>
            {
                RAW_OPENING.captures(&source[index..]).map_or(0, |opening| {
                    let start = opening.get(0).expect("raw opening").end();
                    let delimiter = format!("\"{}", &opening[1]);
                    let end = source[index + start..]
                        .find(&delimiter)
                        .map_or(tail.len(), |offset| start + offset);
                    content = Some(start..end);
                    (end + delimiter.len()).min(tail.len())
                })
            }
            _ => 0,
        };
        if length == 0 {
            index += 1;
            continue;
        }
        let span = index..index + length;
        if let Some(content) = content {
            strings.push((
                span.clone(),
                &source[index + content.start..index + content.end],
            ));
        }
        for byte in &mut code[span] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        if tail[0] == b'\'' {
            code[index] = b'_';
        }
        index += length;
    }
    RustSource {
        code: String::from_utf8(code).expect("source masking preserves UTF-8"),
        strings,
    }
}

fn closing_delimiter(code: &str, open: usize, opening: u8, closing: u8) -> Option<usize> {
    let mut depth = 0;
    for (index, byte) in code.bytes().enumerate().skip(open) {
        if byte == opening {
            depth += 1;
        }
        if byte == closing {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn test_module_offset(rust: &RustSource<'_>) -> Result<Option<usize>, &'static str> {
    static CFG_TEST: LazyLock<Regex> =
        LazyLock::new(|| regex(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]"));
    static MODULE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*mod\s+tests\s*\{"));
    let code = &rust.code;
    let mut depth = 0;
    let mut previous = 0;
    for cfg in CFG_TEST.find_iter(code) {
        for byte in code[previous..cfg.start()].bytes() {
            match byte {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => (),
            }
        }
        previous = cfg.end();
        if depth != 0 {
            continue;
        }
        let module = MODULE
            .find(&code[cfg.end()..])
            .ok_or("top-level cfg(test) must precede mod tests")?;
        let close = closing_delimiter(code, cfg.end() + module.end() - 1, b'{', b'}')
            .ok_or("mod tests has no closing brace")?;
        if !code[close + 1..].trim().is_empty()
            || rust.strings.iter().any(|(span, _)| span.start > close)
        {
            return Err("only comments and whitespace may follow mod tests");
        }
        return Ok(Some(cfg.start()));
    }
    Ok(None)
}

#[test]
fn every_source_file_places_its_test_module_last() {
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        if let Err(error) = test_module_offset(&rust_source(&source)) {
            panic!("{}: {error}", path.display());
        }
    }
}

#[test]
fn test_module_check_rejects_misplaced_tests() {
    for source in [
        "#[cfg(test)] fn test_helper() {}",
        "#[cfg(test)] mod tests { fn f() {} } fn production() {}",
        "#[cfg(test)] mod tests { fn missing_closing_brace() {}",
        "#[cfg(test)] mod tests {} \"trailing literal\"",
        "#[cfg(test)] mod tests {} 'x'",
    ] {
        assert!(
            test_module_offset(&rust_source(source)).is_err(),
            "{source}"
        );
    }
    let source = r##"fn production() {} #[cfg(test)] mod tests { const TEXT: &str = r#"}"#; /* { /* } */ { */ } // }"##;
    assert_eq!(
        test_module_offset(&rust_source(source)),
        Ok(source.find("#[cfg(test)]"))
    );
}

fn entity_model_with_bool_fields(code: &str, attributes: &str) -> bool {
    static DERIVE: LazyLock<Regex> =
        LazyLock::new(|| regex(r"#\s*\[\s*derive\s*\([^)]*\bDeriveEntityModel\s*[,)]"));
    static MODEL: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*pub\s+struct\s+Model\s*\{"));
    static BOOL_FIELD: LazyLock<Regex> = LazyLock::new(|| regex(r"\b\w+\s*:\s*bool\s*(?:,|$)"));
    if !DERIVE.is_match(attributes) {
        return false;
    }
    let Some(model) = MODEL.find(code) else {
        return false;
    };
    let Some(end) = closing_delimiter(code, model.end() - 1, b'{', b'}') else {
        return false;
    };
    BOOL_FIELD.find_iter(&code[model.end()..end]).count() >= 4
}

const ENTITY_EXPECT_REASON: &str =
    "SeaORM DeriveEntityModel requires flat 1:1 fields for SQL BOOLEAN columns";

fn is_ignore_attribute(contents: &str) -> bool {
    static IGNORE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*(?:r#)?ignore\s*(?:[=(,]|$)"));
    static CONDITIONAL: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*(?:r#)?cfg_attr\s*\("));
    if IGNORE.is_match(contents) {
        return true;
    }
    let Some(header) = CONDITIONAL.find(contents) else {
        return false;
    };
    let open = header.end() - 1;
    let Some(close) = closing_delimiter(contents, open, b'(', b')') else {
        return false;
    };
    let arguments = &contents[open + 1..close];
    let mut depth = 0;
    for (index, byte) in arguments.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 && is_ignore_attribute(&arguments[index + 1..]) => return true,
            _ => (),
        }
    }
    false
}

#[test]
fn rust_sources_forbid_ignored_tests() {
    let attribute = regex(r"#\s*(?:!\s*)?\[");
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        for header in attribute.find_iter(&rust.code) {
            if let Some(end) = closing_delimiter(&rust.code, header.end() - 1, b'[', b']') {
                assert!(
                    !is_ignore_attribute(&rust.code[header.end()..end]),
                    "{}: forbidden ignore attribute at byte offset {}",
                    path.display(),
                    header.start()
                );
            }
        }
    }
}

#[test]
fn ignore_policy_covers_direct_and_conditional_attributes() {
    for contents in [
        "ignore",
        " /* comment */ ignore = \"reason\"",
        "r#ignore",
        "ignore()",
        "cfg_attr(test, ignore)",
        "cfg_attr(all(test, unix), inline, cfg_attr(unix, ignore = \"reason\"))",
    ] {
        assert!(
            is_ignore_attribute(&rust_source(contents).code),
            "{contents}"
        );
    }
    for contents in [
        "ignore_other",
        "cfg_attr(any(test, ignore), inline)",
        "doc = \"#[ignore]\"",
    ] {
        assert!(
            !is_ignore_attribute(&rust_source(contents).code),
            "{contents}"
        );
    }
}

fn lint_attribute_violations(path: &Path, rust: &RustSource<'_>) -> Vec<usize> {
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| regex(r"#\s*(!\s*)?\["));
    static LINT: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"\b(",
            "allow",
            "|",
            "expect",
            "|warn|deny|forbid",
            r")\s*\(([^)]*)\)"
        ))
    });
    static EXPECTED: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"^\s*clippy",
            r"\s*::\s*struct_excessive_bools\s*,\s*reason\s*(=)\s*,?\s*$"
        ))
    });
    let code = &rust.code;
    let attributes: Vec<_> = ATTRIBUTE
        .captures_iter(code)
        .filter_map(|capture| {
            let header = capture.get(0)?;
            let end = closing_delimiter(code, header.end() - 1, b'[', b']')?;
            Some((
                header.start()..end + 1,
                header.end()..end,
                capture.get(1).is_some(),
            ))
        })
        .collect();
    let mut violations = Vec::new();
    for (index, (span, body, inner)) in attributes.iter().enumerate() {
        let contents = &code[body.clone()];
        let Some(lint) = LINT.captures(contents) else {
            continue;
        };
        let direct = contents.trim() == &lint[0];
        if !direct && !contents.trim_start().starts_with("cfg_attr") {
            continue;
        }
        let mut start = span.start;
        let mut end = span.end;
        for (previous, _, _) in attributes[..index].iter().rev() {
            if previous.end > start || !code[previous.end..start].trim().is_empty() {
                break;
            }
            start = previous.start;
        }
        for (following, _, _) in &attributes[index + 1..] {
            if following.start < end || !code[end..following.start].trim().is_empty() {
                break;
            }
            end = following.end;
        }
        let arguments = lint.get(2).expect("lint arguments");
        let valid_reason = EXPECTED
            .captures(arguments.as_str())
            .is_some_and(|expected| {
                let equals = expected.get(1).expect("reason assignment").end();
                let reason_start = body.start + arguments.start() + equals;
                let reason_end = body.start + arguments.end();
                let mut reasons = rust
                    .strings
                    .iter()
                    .filter(|(span, _)| span.start >= reason_start && span.end <= reason_end);
                reasons
                    .next()
                    .is_some_and(|(_, text)| *text == ENTITY_EXPECT_REASON)
                    && reasons.next().is_none()
            });
        let allowed_lib_missing_docs = path == Path::new("src/lib.rs")
            && *inner
            && direct
            && &lint[1] == "warn"
            && arguments.as_str().trim() == "missing_docs";
        if allowed_lib_missing_docs {
            continue;
        }
        if path.parent() != Some(Path::new("src/entities"))
            || *inner
            || !direct
            || &lint[1] != "expect"
            || !valid_reason
            || !entity_model_with_bool_fields(&code[end..], &code[start..end])
        {
            violations.push(span.start);
        }
    }
    violations
}

#[test]
fn rust_sources_only_use_the_entity_lint_expectation() {
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        let violations = lint_attribute_violations(&path, &rust_source(&source));
        assert_eq!(
            violations,
            [] as [usize; 0],
            "{}: forbidden lint attributes at byte offsets {violations:?}",
            path.display()
        );
    }
}

#[test]
fn lint_policy_rejects_attributes_outside_the_entity_exception() {
    let permitted = format!(
        concat!(
            "#[derive(Debug, DeriveEntityModel)]\n",
            "#[",
            "expect(clippy::",
            "struct_excessive_bools, reason = {:?})]\n",
            "pub struct Model {{ a: bool, b: bool, c: bool, d: bool }}",
        ),
        ENTITY_EXPECT_REASON
    );
    let entity = Path::new("src/entities/example.rs");
    assert_eq!(
        lint_attribute_violations(entity, &rust_source(&permitted)),
        [] as [usize; 0]
    );
    for path in [
        "src/api/example.rs",
        "tests/example.rs",
        "src/entities/nested/example.rs",
    ] {
        assert_ne!(
            lint_attribute_violations(Path::new(path), &rust_source(&permitted)),
            [] as [usize; 0]
        );
    }
    for source in [
        concat!("#[", "allow(clippy::", "all)] fn f() {}").to_owned(),
        concat!("#![", "allow(clippy::", "all)]").to_owned(),
        concat!("#![", "allow(dead_code)]").to_owned(),
        concat!("#![", "expect(clippy::", "all)]").to_owned(),
        concat!("#[cfg_attr(test, ", "allow(clippy::", "all))] fn f() {}").to_owned(),
        permitted.replace("pub struct Model", "struct Model"),
        permitted.replace("struct Model", "struct Other"),
        permitted.replace("DeriveEntityModel", "Clone"),
        permitted.replace("d: bool", "d: u8"),
        permitted.replace(ENTITY_EXPECT_REASON, "different reason"),
    ] {
        assert_ne!(
            lint_attribute_violations(entity, &rust_source(&source)),
            [] as [usize; 0],
            "{source}"
        );
    }
}

fn production_code_violations(code: &str) -> Vec<&str> {
    static FORBIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"\.\s*(?:unwrap|expect)\s*\(",
            r"|\b(?:panic|todo|unimplemented|dbg)\s*!\s*[(\[{]",
            r"|\bunsafe",
            r"\s*(?:\{|\b(?:fn|impl)\b)",
        ))
    });
    FORBIDDEN.find_iter(code).map(|m| m.as_str()).collect()
}

#[test]
fn rust_production_code_is_panic_free_and_safe() {
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        let end = test_module_offset(&rust)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .unwrap_or(rust.code.len());
        let violations = production_code_violations(&rust.code[..end]);
        assert_eq!(
            violations,
            [] as [&str; 0],
            "{}: forbidden Rust constructs {violations:?}",
            path.display()
        );
    }
}

#[test]
fn inline_rust_tests_do_not_call_expect() {
    let expect_call = regex(r"\.\s*expect\s*\(");
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        if let Some(start) = test_module_offset(&rust).expect("valid inline test module") {
            assert!(
                !expect_call.is_match(&rust.code[start..]),
                "{}: use Result propagation or assertions in inline tests",
                path.display()
            );
        }
    }
}

#[test]
fn production_check_rejects_panics_and_unsafe_code() {
    for source in [
        concat!("value.", "unwrap /* comment */ ()"),
        concat!("value.", "expect(\"message\")"),
        concat!("panic", "!(\"message\")"),
        concat!("todo", "!()"),
        concat!("unimplemented", "!()"),
        concat!("dbg", "!(value)"),
        concat!("unsafe", " { operation(); }"),
        concat!("unsafe", " fn f() {}"),
        concat!("unsafe", " impl Trait for Type {}"),
    ] {
        assert_eq!(
            production_code_violations(&rust_source(source).code).len(),
            1,
            "{source}"
        );
    }
    let ignored = concat!(
        "// value.",
        "unwrap()\n",
        "/* outer /* ",
        "panic!() */ ",
        "todo!() */\n",
        "let cooked = \"\\\"value.",
        "expect()\";\n",
        "let raw = r##\"unsafe",
        " { } \"#\"##;\n",
        "let character = '\"'; let label = 'x';",
    );
    assert_eq!(
        production_code_violations(&rust_source(ignored).code),
        [] as [&str; 0]
    );
}

fn clippy_1100_hazards(code: &str) -> Vec<&str> {
    static MAP_UNWRAP: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"\.\s*map\s*\([^;{}]*\)\s*\.\s*(?:",
            "unwrap_or_default",
            "|",
            "unwrap_or_else",
            r")\s*\("
        ))
    });
    static GROUPED_WILDCARD: LazyLock<Regex> =
        LazyLock::new(|| regex(r"\buse\s+[^;{]*::\s*\{[^}]*\*\s*[^}]*\}"));
    MAP_UNWRAP
        .find_iter(code)
        .chain(GROUPED_WILDCARD.find_iter(code))
        .map(|m| m.as_str())
        .collect()
}

#[test]
fn rust_sources_avoid_clippy_1100_lint_hazards() {
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        let violations = clippy_1100_hazards(&rust.code);
        assert_eq!(
            violations,
            [] as [&str; 0],
            "{}: Rust 1.100.0 Clippy hazards {violations:?}",
            path.display()
        );
    }
}

#[test]
fn clippy_1100_hazard_check_detects_map_unwrap_and_grouped_wildcards() {
    for bad in [
        concat!("opt.map(f).", "unwrap_or_default()"),
        concat!("opt.map(|v| v + 1).", "unwrap_or_else(|| 0)"),
        "use std::collections::{HashMap, *};",
    ] {
        assert_eq!(
            clippy_1100_hazards(&rust_source(bad).code).len(),
            1,
            "{bad}"
        );
    }
    for ok in [
        "opt.map_or_default(f)",
        "opt.map_or_else(|| 0, |v| v + 1)",
        "use super::*;",
    ] {
        assert_eq!(
            clippy_1100_hazards(&rust_source(ok).code),
            [] as [&str; 0],
            "{ok}"
        );
    }
}

const RAW_SQL_MARKERS: &str = concat!(
    r"\bStatement",
    r"\s*::\s*from_\w*\b",
    r"|\b(?:execute_raw|query_raw|query_one_raw|query_all_raw|execute_unprepared|from_raw_sql)\b",
    r"|\bExpr",
    r"\s*::\s*cust\w*\b",
    r"|(?:\.|\bColumnDef\s*::)\s*extra\s*(?:::\s*<[^>]*>\s*)?\(",
);
const SQL_SHAPES: &str = concat!(
    r"(?is)\b(?:INSERT",
    r"(?:\s|\\[nrt])+INTO\b|DELETE",
    r"(?:\s|\\[nrt])+FROM\b",
    r"|UPDATE",
    r"\b[^;]*?(?:\b|\\[nrt])SET\b|SELECT",
    r"\b[^;]*?(?:\b|\\[nrt])FROM\b)",
    r"|^\s*(?:SELECT\s+|PRAGMA\s+|(?:CREATE|ALTER|DROP)\s+(?:TEMP(?:ORARY)?\s+)?(?:TABLE|INDEX|VIEW|TRIGGER|SCHEMA|DATABASE)\b)",
);

fn raw_sql_violations<'a>(path: &str, rust: &'a RustSource<'_>, end: usize) -> Vec<&'a str> {
    static MARKER: LazyLock<Regex> = LazyLock::new(|| regex(RAW_SQL_MARKERS));
    static SQL: LazyLock<Regex> = LazyLock::new(|| regex(SQL_SHAPES));
    let code_matches = MARKER.find_iter(&rust.code[..end]);
    let string_matches = rust
        .strings
        .iter()
        .take_while(|(span, _)| span.start < end)
        .filter(|(_, text)| !(path == "src/db.rs" && *text == "SELECT 1"))
        .flat_map(|(_, text)| SQL.find_iter(text));
    code_matches
        .chain(string_matches)
        .map(|m| m.as_str())
        .collect()
}

fn production_raw_sql() -> impl Iterator<Item = (String, Vec<String>)> {
    rust_files("src").map(|path| {
        let path = path
            .iter()
            .map(|part| part.to_str().expect("UTF-8 path"))
            .collect::<Vec<_>>()
            .join("/");
        let source = read(&path);
        let rust = rust_source(&source);
        let end = test_module_offset(&rust)
            .unwrap_or_else(|error| panic!("{path}: {error}"))
            .unwrap_or(rust.code.len());
        let violations = raw_sql_violations(&path, &rust, end)
            .into_iter()
            .map(str::to_owned)
            .collect();
        (path, violations)
    })
}

#[test]
fn source_uses_typed_queries() {
    for (path, violations) in production_raw_sql() {
        assert_eq!(
            violations,
            [] as [String; 0],
            "{path}: raw SQL {violations:?}"
        );
    }
}

#[test]
fn raw_sql_check_rejects_raw_apis_and_sql_literals() {
    for source in [
        concat!("Statement::", "from_string(db, query)"),
        concat!("Statement::", "from_sql_and_values(db, query, values)"),
        concat!("db.execute_", "raw(statement)"),
        concat!("db.query_", "raw(statement)"),
        concat!("db.query_one_", "raw(statement)"),
        concat!("db.query_all_", "raw(statement)"),
        concat!("db.execute_", "unprepared(query)"),
        concat!("Entity::from_", "raw_sql(statement)"),
        concat!("Expr::", "cust_with_values(query, values)"),
        concat!("ColumnDef::new(name).", "extra(fragment)"),
        concat!("ColumnDef::", "extra(&mut column, fragment)"),
        concat!("column. /* comment */ ", "extra (fragment)"),
        concat!("\"insert", " into records values (1)\""),
        concat!("\"UPDATE", " records\\nSET active = true\""),
        concat!("r#\"SELECT", " *\nFROM records\"#"),
        concat!("\"DELETE", " FROM records\""),
        concat!("\"ALTER", " TABLE records ADD COLUMN active BOOLEAN\""),
        concat!("\"PRAGMA", " foreign_keys\""),
        concat!("\"SELECT", " 1 + 1\""),
    ] {
        let rust = rust_source(source);
        assert_eq!(
            raw_sql_violations("src/example.rs", &rust, source.len()).len(),
            1,
            "{source}"
        );
    }
    let select_one = r#""SELECT 1""#;
    assert_eq!(
        raw_sql_violations("src/db.rs", &rust_source(select_one), select_one.len()),
        [] as [&str; 0]
    );
    assert_eq!(
        raw_sql_violations("src/other.rs", &rust_source(select_one), select_one.len()).len(),
        1
    );
    let comment_only = concat!(
        "// SELECT",
        " * FROM records\n\"Statement::",
        "from_string\""
    );
    assert_eq!(
        raw_sql_violations(
            "src/example.rs",
            &rust_source(comment_only),
            comment_only.len()
        ),
        [] as [&str; 0]
    );
}

fn syntax_errors(relative: &str, source: &str) -> Vec<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::cjs()).parse();
    parsed
        .diagnostics
        .iter()
        .map(|error| {
            let offset = (error
                .labels
                .first()
                .map_or(0, oxc_span::LabeledSpan::offset) as usize)
                .min(source.len());
            let prefix = &source.as_bytes()[..offset];
            let line = prefix.split(|byte| *byte == b'\n').count();
            let column = prefix
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(offset + 1, |newline| offset - newline);
            format!("{relative}:{line}:{column} {error}")
        })
        .collect()
}

#[test]
fn dashboard_assets_exist() {
    for path in [
        "static/app.js",
        "static/index.html",
        "static/style.css",
        "static/favicon.svg",
    ] {
        assert!(repo_path(path).is_file(), "missing dashboard asset {path}");
    }
}

#[test]
fn app_js_parses_without_syntax_errors() {
    for path in files_under("static", false) {
        if path.extension().is_some_and(|ext| ext == "js") {
            let rel = path.to_str().expect("UTF-8 path");
            let errors = syntax_errors(rel, &read(rel));
            assert_eq!(errors, [] as [String; 0], "{}", errors.join("\n"));
        }
    }
}

#[test]
fn the_syntax_check_rejects_broken_javascript() {
    let errors = syntax_errors("fixture.js", "const ok = true;\nconst broken = ;");
    assert!(
        errors
            .iter()
            .any(|error| error.starts_with("fixture.js:2:")),
        "{errors:?}"
    );
}

fn js_tokens(source: &str) -> Vec<&str> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs())
        .with_config(TokensParserConfig)
        .parse();
    parsed
        .tokens
        .iter()
        .map(|token| &source[token.start() as usize..token.end() as usize])
        .collect()
}

fn quoted_capture<'a>(captures: &regex::Captures<'a>) -> &'a str {
    captures
        .iter()
        .skip(1)
        .flatten()
        .next()
        .expect("quoted value")
        .as_str()
}

fn html_ids(source: &str) -> impl Iterator<Item = &str> {
    static ID: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?:^|[\s<])id\s*=\s*(?:"([^"]+)"|'([^']+)')"#));
    ID.captures_iter(source)
        .map(|captures| quoted_capture(&captures))
        .filter(|id| !id.contains("${"))
}

fn rendered_dom_ids(js: &str) -> impl Iterator<Item = &str> {
    static ASSIGNED: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"\.id\s*=\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)"#));
    static SET_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
        regex(r#"\.setAttribute\s*\(\s*(?:"id"|'id')\s*,\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)\s*\)"#)
    });
    html_ids(js)
        .chain(
            ASSIGNED
                .captures_iter(js)
                .map(|captures| quoted_capture(&captures)),
        )
        .chain(
            SET_ATTRIBUTE
                .captures_iter(js)
                .map(|captures| quoted_capture(&captures)),
        )
        .filter(|id| !id.contains("${"))
}

fn queried_dom_ids(js: &str) -> BTreeSet<&str> {
    static LOOKUP: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r##"\b(?:(?:el|getElementById)\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)\s*\)|querySelector(?:All)?\s*\(\s*(?:"#([\w-]+)"|'#([\w-]+)'|`#([\w-]+)`)\s*\))"##,
        )
    });
    LOOKUP
        .captures_iter(js)
        .map(|captures| quoted_capture(&captures))
        .filter(|id| !id.contains("${"))
        .collect()
}

fn missing_dom_ids<'a>(html: &'a str, js: &'a str) -> BTreeSet<&'a str> {
    let declared: BTreeSet<_> = html_ids(html).chain(rendered_dom_ids(js)).collect();
    queried_dom_ids(js).difference(&declared).copied().collect()
}

fn unused_rendered_dom_ids<'a>(html: &'a str, js: &'a str) -> BTreeSet<&'a str> {
    let static_ids: BTreeSet<_> = html_ids(html).collect();
    let queried = queried_dom_ids(js);
    rendered_dom_ids(js)
        .filter(|id| !static_ids.contains(id) && !queried.contains(id))
        .collect()
}

#[test]
fn every_get_element_by_id_target_is_declared_in_html_or_rendered_by_js() {
    let html = read("static/index.html");
    let js = read("static/app.js");
    assert_ne!(
        queried_dom_ids(&js),
        BTreeSet::new(),
        "expected dashboard DOM lookups"
    );
    let ids: Vec<_> = html_ids(&html).collect();
    assert_eq!(
        ids.len(),
        ids.iter().collect::<BTreeSet<_>>().len(),
        "duplicate static IDs"
    );
    let missing = missing_dom_ids(&html, &js);
    assert_eq!(
        missing,
        BTreeSet::new(),
        "DOM lookups have no declared IDs: {missing:?}"
    );
}

#[test]
fn dom_id_check_rejects_missing_single_and_double_quoted_ids() {
    let js = r#"
        el('single-el'); el("double-el");
        document.getElementById('single-get'); document.getElementById("double-get");
        panel("no"); model('no'); el('${dynamic}');
        el('html'); el("rendered"); el('assigned');
        node.innerHTML = `<div id='rendered'></div>`; node.id = "assigned";
    "#;
    assert_eq!(
        missing_dom_ids(r#"<div id="html"></div>"#, js),
        BTreeSet::from(["single-el", "double-el", "single-get", "double-get"])
    );
}

#[test]
fn rendered_form_ids_are_referenced() {
    let html = read("static/index.html");
    let js = read("static/app.js");
    let unused = unused_rendered_dom_ids(&html, &js);
    assert_eq!(
        unused,
        BTreeSet::new(),
        "unreferenced rendered IDs: {unused:?}"
    );
}

#[test]
fn reverse_dom_check_rejects_unreferenced_rendered_and_assigned_ids() {
    let js = r#"
        form.innerHTML = `<input id="looked-up"><input id="stale"><input id="static">`;
        el('looked-up');
        node.id = 'unused-assignment';
        node.setAttribute("id", 'queried-attribute');
        document.querySelector('#queried-attribute');
        node.setAttribute('id', 'unused-attribute');
    "#;
    assert_eq!(missing_dom_ids("", js), BTreeSet::new());
    assert_eq!(
        unused_rendered_dom_ids(r#"<div id="static"></div>"#, js),
        BTreeSet::from(["stale", "unused-assignment", "unused-attribute"]),
    );
}

fn missing_tab_panels(html: &str) -> BTreeSet<String> {
    static TAB: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?:^|\s)data-tab\s*=\s*(?:"([\w-]+)"|'([\w-]+)')"#));
    let ids: BTreeSet<_> = html_ids(html).collect();
    TAB.captures_iter(html)
        .map(|captures| format!("tab-{}", quoted_capture(&captures)))
        .filter(|panel| !ids.contains(panel.as_str()))
        .collect()
}

#[test]
fn every_tab_button_in_index_html_has_a_matching_panel() {
    let html = read("static/index.html");
    let js = read("static/app.js");
    assert!(html.contains("data-tab="), "expected dashboard tabs");
    let missing = missing_tab_panels(&html);
    assert_eq!(missing, BTreeSet::new(), "missing tab panels: {missing:?}");
    let tab_attr = regex(r#"(?:^|\s)data-tab\s*=\s*(?:"([\w-]+)"|'([\w-]+)')"#);
    for cap in tab_attr.captures_iter(&html) {
        let tab_name = quoted_capture(&cap);
        let expected_panel = format!("tab-{tab_name}");
        assert!(
            js.contains(&expected_panel),
            "static/app.js must reference tab panel '{expected_panel}'"
        );
    }
}

#[test]
fn tab_pairing_rejects_a_missing_panel() {
    let html = r#"<button data-tab="keys"></button><button data-tab='rules'></button><div id='tab-rules'></div>"#;
    assert_eq!(
        missing_tab_panels(html),
        BTreeSet::from(["tab-keys".to_owned()])
    );
}

fn subpath_violations(js: &str) -> Vec<&'static str> {
    let mut violations = Vec::new();
    let hardcoded_root_fetch = regex(r#"\bfetch\s*\(\s*(?:'/|"/|`(?:\$\{[^}]+\})?/)"#);
    let root_fetch_literal = regex(r#"\bfetch\s*\(\s*(?:'/|"/|`/)"#);
    if root_fetch_literal.is_match(js) {
        violations.push("fetch URL must not hardcode root-relative '/'");
    }
    let fetches = regex(r"\bfetch\s*\(").find_iter(js).count();
    let request_url_fetches = regex(r"\bfetch\s*\(\s*requestUrl\s*,")
        .find_iter(js)
        .count();
    if fetches == 0 || fetches != request_url_fetches || hardcoded_root_fetch.is_match(js) {
        violations.push("fetch URL must use derived requestUrl from REQUEST_BASE");
    }
    let expected = [
        (
            "const REQUEST_BASE = deriveRequestBase();",
            "derive the request base",
        ),
        (
            "const path = window.location.pathname;",
            "read the dashboard location",
        ),
        (
            "const signingBase = Session.apiBaseOverride;",
            "read independent signing base",
        ),
        (
            "const signTarget = `${signingBase}${path}`;",
            "sign target with signingBase",
        ),
        (
            "localStorage.getItem('sdl_api_base')",
            "read the stored override",
        ),
        (
            "localStorage.setItem('sdl_api_base', normalized)",
            "persist the override",
        ),
        (
            "const requestUrl = `${REQUEST_BASE}${path}`.replace(/\\/{2,}/g, '/');",
            "build requestUrl from REQUEST_BASE",
        ),
        (
            "hmacSign(Session.signingSecret, method, signTarget, timestamp, body)",
            "sign with signTarget and Session.signingSecret",
        ),
    ];
    violations.extend(
        expected
            .into_iter()
            .filter_map(|(fragment, diagnostic)| (!js.contains(fragment)).then_some(diagnostic)),
    );
    violations
}

#[test]
fn dashboard_requests_and_signatures_use_independent_bases() {
    let violations = subpath_violations(&read("static/app.js"));
    assert_eq!(violations, [] as [&str; 0], "{violations:?}");
}

#[test]
fn subpath_check_rejects_root_relative_fetches_and_shared_bases() {
    let js = read("static/app.js");
    for (original, broken, diagnostic) in [
        ("fetch(requestUrl, {", "fetch('/api/keys', {", "fetch URL"),
        (
            "const signTarget = `${signingBase}${path}`;",
            "const signTarget = `${REQUEST_BASE}${path}`;",
            "sign target",
        ),
    ] {
        let broken_js = js.replace(original, broken);
        assert_ne!(js, broken_js, "expected JS fragment {original}");
        let violations = subpath_violations(&broken_js);
        assert!(
            violations.iter().any(|error| error.starts_with(diagnostic)),
            "{violations:?}"
        );
    }
}

const HTML_TAG_TAIL: &str = r#"(?:[^>"']|"[^"]*"|'[^']*')*>"#;

fn html_attributes(tag: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
        regex(r#"\s+([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?"#)
    });
    ATTRIBUTE.captures_iter(tag).map(|attr| {
        (
            attr.get(1).expect("attribute name").as_str(),
            attr.iter()
                .skip(2)
                .flatten()
                .next()
                .map(|value| value.as_str()),
        )
    })
}

#[test]
fn login_form_exposes_an_optional_api_base_override_field() {
    let html = read("static/index.html");
    let input = regex(&format!(r"(?i)<input\b{HTML_TAG_TAIL}"));
    let field = input
        .find_iter(&html)
        .find(|tag| {
            html_attributes(tag.as_str()).any(|(name, value)| {
                name.eq_ignore_ascii_case("id") && value == Some("login-api-base")
            })
        })
        .expect("index.html must have a #login-api-base input");
    assert!(
        html_attributes(field.as_str()).all(|(name, _)| !name.eq_ignore_ascii_case("required")),
        "#login-api-base must be optional"
    );
}

fn literal_text(token: &str) -> Option<&str> {
    let first = token.as_bytes().first()?;
    if matches!(first, b'\'' | b'"' | b'`') {
        Some(
            token[1..]
                .strip_suffix(char::from(*first))
                .unwrap_or(&token[1..]),
        )
    } else {
        None
    }
}

fn key_route(token: &str) -> bool {
    literal_text(token)
        .and_then(|path| path.strip_prefix("/api/keys"))
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(['/', '?']))
}

fn master_property(tokens: &[&str]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        let next = tokens.get(index + 1).copied();
        let previous = index.checked_sub(1).and_then(|i| tokens.get(i)).copied();
        let property = *token == "is_master" || literal_text(token) == Some("is_master");
        property
            && match (previous, next) {
                (Some("{" | ","), Some(":" | "," | "}")) | (Some("."), Some("=")) => true,
                (Some("["), Some("]")) => {
                    tokens.get(index + 2) == Some(&"=") || tokens.get(index + 2) == Some(&":")
                }
                _ => false,
            }
    })
}

fn payload_includes_master(tokens: &[&str], payload: &[&str], call: usize) -> bool {
    if master_property(payload)
        || payload
            .windows(2)
            .any(|pair| pair[0] == "..." && payload_includes_master(tokens, &pair[1..], call))
        || payload.windows(5).any(|pair| {
            pair[..4] == ["JSON", ".", "stringify", "("]
                && payload_includes_master(tokens, &pair[4..], call)
        })
    {
        return true;
    }
    let [name] = payload else {
        return false;
    };
    let Some((binding, _)) = tokens[..call]
        .windows(3)
        .enumerate()
        .rev()
        .find(|(index, window)| {
            matches!(window[0], "const" | "let" | "var")
                && window[1] == *name
                && window[2] == "="
                && value_end(&tokens[*index..call], &["}"]) == call - index
        })
    else {
        return false;
    };
    let initializer = &tokens[binding + 3..call];
    let end = value_end(initializer, &[";", ","]);
    let mutations = &initializer[end..];
    payload_includes_master(tokens, &initializer[..end], binding)
        || mutations.iter().enumerate().any(|(index, token)| {
            token == name
                && match &mutations[index + 1..] {
                    [".", "is_master", "=", ..] => true,
                    ["[", key, "]", "=", ..] => literal_text(key) == Some("is_master"),
                    ["=", rhs @ ..] => {
                        let start = binding + 3 + end + index + 2;
                        payload_includes_master(tokens, &rhs[..value_end(rhs, &[";", "}"])], start)
                    }
                    _ => false,
                }
        })
}

fn key_payload_violations(js: &str) -> Vec<&str> {
    let tokens = js_tokens(js);
    tokens
        .windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            let [operation, "("] = pair else {
                return None;
            };
            let args = &tokens[index + 2..];
            let route_index = match *operation {
                "post" | "put" | "patch" | "fetch" => 0,
                "apiCall" | "request"
                    if args
                        .first()
                        .and_then(|method| literal_text(method))
                        .is_some_and(|m| matches!(m, "POST" | "PUT" | "PATCH")) =>
                {
                    2
                }
                _ => return None,
            };
            let route = args.get(route_index)?;
            if !key_route(route) {
                return None;
            }
            let rest = &args[route_index..];
            let comma = value_end(rest, &[",", ")"]);
            if rest.get(comma) != Some(&",") {
                return None;
            }
            let payload = rest.get(comma + 1..)?;
            let end = value_end(payload, &[",", ")"]);
            payload_includes_master(&tokens, &payload[..end], index).then_some(*route)
        })
        .collect()
}

#[test]
fn the_dashboard_never_sends_is_master_in_a_key_payload() {
    let js = read("static/app.js");
    let violations = key_payload_violations(&js);
    assert_eq!(
        violations,
        [] as [&str; 0],
        "is_master sent in key payloads: {violations:?}"
    );
}

#[test]
fn key_payload_check_rejects_writing_is_master_but_accepts_reads() {
    let js = r"
        apiCall('POST', '/api/keys', {is_master: me.is_master});
        const payload = { name: 'updated' };
        payload['is_master'] = true;
        apiCall('PUT', `/api/keys/${existing.id}`, payload);
        const body = { 'is_master': true };
        client.patch('/api/keys/example', body);
        client.post('/api/keys', { ...body });
        fetch('/api/keys', { method: 'POST', body: JSON.stringify(body) });
        let replacement = {};
        replacement = { ['is_master']: true };
        client.request('PUT', '/api/keys/example', replacement);
        { const payload = { is_master: true }; client.post('/api/other', payload); }
        client.post('/api/other', {is_master: true});
        apiCall('POST', '/api/keys', { name: existing?.is_master ? 'master' : 'regular' });
        if (profile.is_master || me.is_master) apiCall('GET', '/api/keys');
    ";
    assert_eq!(key_payload_violations(js).len(), 6);
}

#[test]
fn key_payload_check_covers_the_dashboard_create_and_update_forms() {
    let js = read("static/app.js");
    for field in [
        "name: el('kf-name').value.trim(),",
        "bound_ips: el('kf-bound-ips').value.trim() || null,",
    ] {
        let broken = js.replace(field, &format!("is_master: true, {field}"));
        assert_ne!(js, broken, "expected dashboard form field {field}");
        assert_ne!(key_payload_violations(&broken), [] as [&str; 0], "{field}");
    }
}

fn external_url(url: &str) -> bool {
    let url = url.trim_start().to_ascii_lowercase();
    ["https://", "http://", "//", "wss://", "ws://"]
        .iter()
        .any(|prefix| url.starts_with(prefix))
}

fn js_external_urls(source: &str) -> Vec<&str> {
    let tokens = js_tokens(source);
    tokens
        .iter()
        .enumerate()
        .filter_map(|(index, token)| {
            let url = literal_text(token)?;
            if !external_url(url) {
                return None;
            }
            let active = match &tokens[..index] {
                [.., "fetch" | "WebSocket" | "EventSource" | "import", "("]
                | [.., "new", "WebSocket" | "EventSource"]
                | [.., "import" | "from"] => true,
                [.., "[", property, "]", "="] => {
                    matches!(literal_text(property), Some("src" | "href"))
                }
                [.., property, "=" | ":"] => {
                    matches!(*property, "src" | "href")
                        || matches!(literal_text(property), Some("src" | "href"))
                }
                _ => false,
            };
            active.then_some(url)
        })
        .collect()
}

fn external_asset_violations<'a>(source: &'a str, extension: &str) -> Vec<&'a str> {
    static BANNED: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?i)fonts\.(?:googleapis|gstatic)|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|data:image/svg\+xml",
        )
    });
    static CSS: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)@import\b|\burl\(\s*['"]?\s*(?:https?:)?//"#));
    static TAG: LazyLock<Regex> = LazyLock::new(|| {
        regex(&format!(
            r"(?i)<(?:script|link|img|iframe|source|object)\b{HTML_TAG_TAIL}"
        ))
    });
    let mut violations: Vec<_> = BANNED
        .find_iter(source)
        .chain(CSS.find_iter(source))
        .map(|m| m.as_str())
        .collect();
    if matches!(extension, "html" | "js") {
        for tag in TAG.find_iter(source) {
            for (name, value) in html_attributes(tag.as_str()) {
                let name = name.to_ascii_lowercase();
                if let Some(value) = value {
                    match name.as_str() {
                        "src" | "href" | "data" if external_url(value) => violations.push(value),
                        "srcset" => {
                            violations.extend(value.split(',').filter(|url| external_url(url)));
                        }
                        _ => (),
                    }
                }
            }
        }
    }
    if extension == "js" {
        violations.extend(js_external_urls(source));
    }
    violations
}

#[test]
fn frontend_has_no_external_assets_or_svg_data_uris() {
    for path in files_under("static", false) {
        if let Some(extension @ ("html" | "css" | "js")) =
            path.extension().and_then(|ext| ext.to_str())
        {
            let source = read(path.to_str().expect("UTF-8 path"));
            let violations = external_asset_violations(&source, extension);
            assert_eq!(
                violations,
                [] as [&str; 0],
                "{}: forbidden frontend assets {violations:?}",
                path.display()
            );
        }
    }
}

#[test]
fn offline_asset_check_rejects_external_resources_and_svg_data() {
    for (extension, source) in [
        ("css", "background: url(data:image/svg+xml;base64,abc)"),
        ("css", "@import 'local.css';"),
        ("css", "background: url( 'https://example.test/bg' );"),
        ("css", "background: url(//example.test/bg);"),
        (
            "html",
            "<script src='https://example.test/app.js'></script>",
        ),
        (
            "html",
            "<link href=//example.test/style.css rel=stylesheet>",
        ),
        ("html", "<img src='http://example.test/img'>"),
        ("html", "<iframe src=//example.test/frame></iframe>"),
        (
            "html",
            "<source srcset='/local.png 1x, //example.test/large.png 2x'>",
        ),
        (
            "html",
            "<object data='https://example.test/plugin'></object>",
        ),
        ("js", "fetch (\n 'https://example.test/data');"),
        ("js", "new WebSocket('wss://example.test/socket');"),
        ("js", "new EventSource(`http://example.test/events`);"),
        ("js", "import('https://example.test/module.js');"),
        ("js", "import x from 'https://example.test/module.js';"),
        ("js", "node.src = 'https://example.test/img';"),
        ("js", "node.href = '//example.test/page';"),
        (
            "js",
            "node.innerHTML = `<img src='http://example.test/image'>`;",
        ),
    ] {
        assert_ne!(
            external_asset_violations(source, extension),
            [] as [&str; 0],
            "{source}"
        );
    }
    let benign = r#"const help = `<input placeholder="https://..."><code>http://...:2375</code>`;
        const example = "http://127.0.0.1:8080";
        const svg = `<svg xmlns="https://example.org/ns/svg"></svg>`;
        const local = `<img src="./local.png" alt="try https://example.test">`;
        fetch(requestUrl, {});"#;
    assert_eq!(external_asset_violations(benign, "js"), [] as [&str; 0]);
}

fn css_without_comments(css: &str) -> String {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?s)/\*.*?\*/"));
    COMMENT.replace_all(css, "").into_owned()
}

fn css_style_violations(css: &str) -> Vec<&'static str> {
    let stripped = css_without_comments(css);
    let mut violations = Vec::new();
    for (token, msg) in [
        ("--bg-main: #232629;", "missing Breeze Dark --bg-main token"),
        (
            "--bg-surface: #31363b;",
            "missing Breeze Dark --bg-surface token",
        ),
        ("--bg-card: #31363b;", "missing Breeze Dark --bg-card token"),
        (
            "--bg-input: #17191b;",
            "missing Breeze Dark --bg-input token",
        ),
        (
            "--text-main: #eff0f1;",
            "missing Breeze Dark --text-main token",
        ),
        (
            "--text-muted: #bdc3c7;",
            "missing Breeze Dark --text-muted token",
        ),
        ("--accent: #1cdc9a;", "missing Breeze Dark --accent token"),
        (
            "--highlight: #3daee9;",
            "missing Breeze Dark --highlight token",
        ),
        ("--border: #4d5057;", "missing Breeze Dark --border token"),
        ("--danger: #e74c3c;", "missing Breeze Dark --danger token"),
        ("--warning: #f39c12;", "missing Breeze Dark --warning token"),
    ] {
        if !stripped.contains(token) {
            violations.push(msg);
        }
    }

    let container_rule = regex(r"(?s)\.container\s*\{([^}]*)\}");
    let container_body = container_rule
        .captures(&stripped)
        .and_then(|c| c.get(1))
        .map_or("", |m| m.as_str());
    if !container_body.contains("max-width: min(2400px, 96vw)") {
        violations.push(".container must set max-width: min(2400px, 96vw)");
    }
    if regex(r"(?i)\btransform\s*:").is_match(container_body) {
        violations.push(".container must not apply transform");
    }

    let hidden_rule = regex(r"(?s)\.container\.hidden\s*\{([^}]*)\}");
    if let Some(body) = hidden_rule
        .captures(&stripped)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        && regex(r"(?i)\btransform\s*:").is_match(body)
    {
        violations.push(".container.hidden must not apply transform");
    }
    violations
}

#[test]
fn style_css_enforces_breeze_dark_tokens_and_modal_safe_container() {
    let violations = css_style_violations(&read("static/style.css"));
    assert_eq!(violations, [] as [&str; 0], "{violations:?}");
}

#[test]
fn css_policy_rejects_container_transform() {
    let css = read("static/style.css");
    let broken = css.replace(
        ".container.hidden {\n    opacity: 0;",
        ".container.hidden {\n    opacity: 0;\n    transform: translateY(-4px);",
    );
    assert_ne!(css, broken);
    let violations = css_style_violations(&broken);
    assert!(
        violations
            .iter()
            .any(|v| v.contains(".container.hidden must not apply transform")),
        "{violations:?}"
    );
}

const FORBIDDEN_CRATES: [&str; 3] = ["chrono-tz", "sea-orm-migration", "tokio-cron-scheduler"];

#[test]
fn dependency_lockfile_and_rust_paths_exclude_removed_crates() {
    let lock = read("Cargo.lock");
    for name in FORBIDDEN_CRATES {
        assert!(
            !lock
                .lines()
                .any(|line| line == format!("name = \"{name}\"")),
            "{name} in Cargo.lock"
        );
    }

    let import = regex(r"\b(?:chrono|chrono_tz|sea_orm_migration|tokio_cron_scheduler)\s*::");
    for root in ["src", "tests"] {
        for path in files_under(root, true) {
            if path.extension().is_some_and(|extension| extension == "rs") {
                let source = std::fs::read_to_string(&path).expect("read Rust source");
                assert!(
                    !import.is_match(&source),
                    "removed dependency path in {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn workflows_hooks_and_metadata_files_exist() {
    for required in [
        ".forgejo/workflows/ci-fmt.yml",
        ".forgejo/workflows/ci-audit.yml",
        ".forgejo/workflows/ci-web.yml",
        ".forgejo/workflows/ci-rust.yml",
        ".forgejo/workflows/ci-docs.yml",
        ".forgejo/workflows/ci-e2e.yml",
        ".forgejo/workflows/github-ci-feedback.yml",
        ".forgejo/workflows/update-readme-each-month.yml",
        "scripts/ci-dispatch.mjs",
        ".github/workflows/ci.yml",
        ".github/workflows/docker-publish.yml",
        "scripts/pre_push.sh",
        "scripts/verify_convergence.sh",
        ".githooks/pre-push",
        ".cargo/audit.toml",
        ".dockerignore",
        "LICENSE",
        "docker-compose.yml",
        "AGENT.MD",
        "README.md",
        "docs/INDEX.md",
        "docs/specs/GOALS.md",
        "docs/specs/FEATURES.md",
        "docs/contracts/UI_CONTRACT.md",
        "docs/contracts/API_REFERENCE.md",
        "docs/contracts/RBAC_MODEL.md",
        "docs/contracts/SCHEMA.MD",
        "docs/architecture/FILE_MAP.MD",
        "scripts/verify_req_traceability.sh",
        "tests_blackbox/run_blackbox.py",
        ".agents/skills/use-dns-list/SKILL.md",
    ] {
        assert!(repo_path(required).is_file(), "missing {required}");
    }
}

fn audit_exclusion_violation(source: &str) -> bool {
    let line_continuation = regex(r"\\[ \t]*\r?\n");
    let normalized = line_continuation.replace_all(source, " ");
    let allowed = regex(r#"(?i)--ignore\s+RUSTSEC-2026-0543(?:\s|['"]|$)"#);
    let scrubbed = allowed.replace_all(&normalized, " ");
    let ignored =
        regex(r#"(?mi)--ignore\s+(?:['"])?RUSTSEC-|(?:^|[^A-Za-z0-9_-])["']?ignore["']?\s*[:=]"#);
    ignored.is_match(&scrubbed)
}

#[test]
fn audit_exclusion_allows_paths_ignore_only() {
    assert!(!audit_exclusion_violation("paths-ignore:\n  - 'docs/**'\n"));
    assert!(audit_exclusion_violation(
        "cargo audit --ignore RUSTSEC-2024-0001"
    ));
    assert!(audit_exclusion_violation(
        "ignore = [\"RUSTSEC-2024-0001\"]"
    ));
    assert!(audit_exclusion_violation(
        "\"ignore\": [\"RUSTSEC-2024-0001\"]"
    ));
}

#[test]
fn cargo_audit_has_no_advisory_exclusions() {
    let rustsec = regex(r"(?i)RUSTSEC(?:-[0-9]{4}-[0-9]+)?");
    let yaml_filter = |path: &PathBuf| {
        matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        )
    };
    let paths = [repo_path(".cargo/audit.toml")]
        .into_iter()
        .chain(
            files_under(".github/workflows", true)
                .into_iter()
                .filter(yaml_filter),
        )
        .chain(
            files_under(".forgejo/workflows", true)
                .into_iter()
                .filter(yaml_filter),
        )
        .chain(
            files_under("scripts", false)
                .into_iter()
                .filter(|path| path.extension().is_some_and(|extension| extension == "sh")),
        )
        .chain(files_under(".githooks", true));
    for path in paths {
        let source = std::fs::read_to_string(&path).expect("read audit policy input");
        assert!(
            !audit_exclusion_violation(&source),
            "advisory exclusion in {}",
            path.display()
        );
        for matched in rustsec.find_iter(&source) {
            assert!(
                matched.as_str().eq_ignore_ascii_case("RUSTSEC-2026-0543"),
                "disallowed RUSTSEC reference ({}) in {}",
                matched.as_str(),
                path.display()
            );
        }
    }
    assert!(audit_exclusion_violation(
        r#""ignore" = ["RUSTSEC-2024-0001"]"#
    ));
    assert!(audit_exclusion_violation(
        r"'ignore' = ['RUSTSEC-2024-0001']"
    ));
    assert!(audit_exclusion_violation(
        r#""ignore": ["RUSTSEC-2024-0001"]"#
    ));
    assert!(audit_exclusion_violation(
        "cargo audit --ignore \\\nRUSTSEC-2024-0001\n"
    ));
    assert!(!audit_exclusion_violation("[advisories]\n"));
}

#[test]
fn ci_and_scripts_enforce_uncompiled_chrono_and_arrow_tree_guards() {
    for gate in [
        ".forgejo/workflows/ci-audit.yml",
        ".github/workflows/ci.yml",
        "scripts/pre_push.sh",
        "scripts/test_e2e.sh",
    ] {
        let source = read(gate);
        for needle in [
            "[ -f Cargo.lock ] || cargo generate-lockfile --quiet",
            "CARGO_TERM_COLOR=never",
            "cargo tree --prefix none --format '{p}' --target all -i chrono",
            "cargo tree --prefix none --format '{p}' --target all -i arrow",
            "warning: nothing to print.",
            "did not match any packages",
        ] {
            assert!(
                source.contains(needle),
                "{gate} is missing required uncompiled-crate guard: {needle}"
            );
        }
    }
}

fn unpinned_workflow_uses(source: &str) -> Vec<(usize, String)> {
    let uses_key = regex(r"(?:^\s*(?:-\s*)?|[{,]\s*)uses:\s*(.*)$");
    let scalar_value = regex(r#"^(?:'([^']*)'|"([^"]*)"|([^\s#,}'"]+))(?:\s*(?:#.*|[,}].*)?)$"#);
    let pinned_sha = regex(r"^[^@\s]+@[0-9a-f]{40}$");
    source
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            if line.trim_start().starts_with('#') {
                return None;
            }
            let rest = uses_key.captures(line)?.get(1)?.as_str().trim();
            let target = scalar_value
                .captures(rest)
                .and_then(|caps| caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)))
                .map_or(rest, |m| m.as_str());
            if target.starts_with("./") || pinned_sha.is_match(target) {
                None
            } else {
                Some((idx + 1, target.to_owned()))
            }
        })
        .collect()
}

#[test]
fn workflows_pin_actions_to_full_commit_shas() {
    let yaml_filter = |path: &PathBuf| {
        matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        )
    };
    let workflow_files: Vec<PathBuf> = files_under(".github/workflows", true)
        .into_iter()
        .chain(files_under(".forgejo/workflows", true))
        .filter(yaml_filter)
        .collect();
    assert!(!workflow_files.is_empty(), "expected CI workflow files");
    for path in workflow_files {
        let source = read(path.to_str().expect("UTF-8 workflow path"));
        let unpinned = unpinned_workflow_uses(&source);
        assert_eq!(
            unpinned,
            Vec::new(),
            "unpinned action reference in {}: {unpinned:?}",
            path.display()
        );
    }
    for bad in [
        "      - uses: actions/checkout@main\n",
        "      - uses: actions/checkout@v4\n",
        "      - uses: actions/checkout@v4   \n",
        "      - uses: \"actions/checkout@v4\"   \n",
        "      - uses: actions/checkout@v4#comment\n",
        "      - { uses: actions/checkout@v4 }\n",
        "      - { name: check, uses: actions/checkout@v4 }\n",
        "      - uses: |\n          actions/checkout@v4\n",
    ] {
        assert_eq!(unpinned_workflow_uses(bad).len(), 1, "missed: {bad:?}");
    }
    assert_eq!(
        unpinned_workflow_uses(
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n"
        ),
        Vec::new()
    );
    assert_eq!(
        unpinned_workflow_uses(
            "      - { uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 }\n"
        ),
        Vec::new()
    );
}

fn documented_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ip.is_documentation() || ip == std::net::Ipv4Addr::LOCALHOST,
        std::net::IpAddr::V6(ip) => {
            ip.segments()[..2] == [0x2001, 0x0db8]
                || ip.is_loopback()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| documented_ip(v4.into()))
        }
    }
}

fn documented_host(host: &str) -> bool {
    let host = host.replace("[.]", ".").replace("(.)", ".");
    let host = host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    if let Ok(ip) = host.parse() {
        return documented_ip(ip);
    }
    matches!(host.as_str(), "localhost" | "localhost.localdomain")
        || host.rsplit_once('.').is_some_and(|(_, suffix)| {
            matches!(suffix, "localhost" | "test" | "invalid" | "example")
        })
        || ["example.com", "example.org", "example.net"]
            .iter()
            .any(|suffix| {
                host == *suffix
                    || host
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
}

fn bare_dns_candidate(line: &str, start: usize, end: usize, host: &str) -> bool {
    let refanged = host.replace("[.]", ".").replace("(.)", ".");
    let Some((_, tld)) = refanged.rsplit_once('.') else {
        return false;
    };
    let prefix = &line[..start];
    let suffix = &line[end..];
    let next = suffix.chars().next();
    if next.is_some_and(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-'))
        || (prefix.ends_with('/') && !prefix.ends_with("//"))
    {
        return false;
    }
    let tld = tld.to_ascii_lowercase();
    if tld.starts_with("xn--")
        || !tld.is_ascii()
        || matches!(tld.as_str(), "local" | "internal" | "localhost" | "onion")
        || psl::suffix(tld.as_bytes()).is_some_and(|suffix| suffix.typ() == Some(psl::Type::Icann))
    {
        return true;
    }
    // Unregistered namespaces can still appear in fixtures or leaked internal configuration.
    let prev = prefix.chars().next_back();
    let paired_quotes = matches!(prev, Some('\'' | '"' | '`')) && prev == next;
    let standalone = prefix.trim().is_empty() && suffix.trim().is_empty();
    let artifact_extension = matches!(
        tld.as_str(),
        "acl"
            | "conf"
            | "css"
            | "dat"
            | "db"
            | "doc"
            | "env"
            | "gz"
            | "html"
            | "js"
            | "json"
            | "lock"
            | "log"
            | "pdf"
            | "toml"
            | "txt"
            | "yaml"
            | "yml"
    );
    !artifact_extension && (standalone || paired_quotes)
}

fn production_endpoints<'a>(source: &'a str, code: Option<&str>) -> Vec<&'a str> {
    static EXPLICIT: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?i)(?:https?|ftp|postgres(?:ql)?|mysql)://(?:[^/\s@`]+@)?(\[[0-9a-f:.]+\]|[\p{L}0-9_][\p{L}0-9_.-]*)",
        )
    });
    static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"(?i)\b(?:[\p{L}0-9][\p{L}0-9-]*(?:\.|\[\.\]|\(\.\)))+",
            r"(?:xn--[a-z0-9-]+|[\p{L}]{2,63})\.?(?:\b|$)",
        ))
    });
    static IPV4: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"));
    static IPV6: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?i)[0-9a-f:]*:[0-9a-f:]+:[0-9a-f:.]*"));
    EXPLICIT
        .captures_iter(source)
        .filter_map(|capture| capture.get(1))
        .map(|value| value.as_str())
        .chain(DOMAIN.find_iter(source).filter_map(|value| {
            let token = value.as_str();
            let host = token.trim_end_matches('.');
            let range = value.range();
            let qualified_identifier = code
                .and_then(|code| code.get(range.clone()))
                .is_some_and(|identifier| identifier == token)
                && host.split('.').all(|part| {
                    part.bytes().all(|byte| byte.is_ascii_digit())
                        || (part.starts_with(char::is_alphabetic)
                            && part.chars().all(|ch| ch.is_alphanumeric() || ch == '_'))
                });
            (!qualified_identifier && bare_dns_candidate(source, range.start, range.end, host))
                .then_some(host)
        }))
        .chain(
            IPV4.find_iter(source)
                .map(|value| value.as_str())
                // Unspecified addresses also appear as literal bind and sinkhole settings.
                // Explicit URL hosts above always pass through the strict endpoint check.
                .filter(|value| *value != "0.0.0.0" && value.parse::<std::net::Ipv4Addr>().is_ok()),
        )
        .chain(
            IPV6.find_iter(source)
                .map(|value| value.as_str())
                .filter(|value| *value != "::" && value.parse::<std::net::Ipv6Addr>().is_ok()),
        )
        .filter(|value| !documented_host(value))
        .collect()
}

#[test]
fn onboarding_and_root_documentation_use_placeholder_endpoints() {
    for document in ["README.md", "AGENT.MD"] {
        let content = read(document);
        let head: Vec<_> = content.lines().take(10).collect();
        assert!(
            head.iter()
                .any(|line| line.contains("](docs/specs/GOALS.md)")),
            "{document} must link to docs/specs/GOALS.md within the first 10 lines"
        );
        assert!(
            head.iter().any(|line| line.contains("](docs/INDEX.md)")),
            "{document} must link to docs/INDEX.md within the first 10 lines"
        );
    }
    assert!(
        read("README.md")
            .lines()
            .any(|line| line.trim() == "## Last Update"),
        "README.md must declare '## Last Update' for update-readme-each-month.yml"
    );
    assert_ne!(read("docs/specs/GOALS.md").trim(), "");
}

fn is_forbidden_working_markdown(path: &Path) -> bool {
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let upper_stem = stem.to_ascii_uppercase();
    matches!(upper_stem.as_str(), "AGENT_NOTES" | "RESEARCH_BRIEF")
        || upper_stem.starts_with("BENCHMARK_")
        || upper_stem.ends_with("_REPORT")
        || upper_stem.ends_with("_NOTES")
        || upper_stem.ends_with("_PLAN")
}

fn docs_index_missing_entries(index_text: &str, doc_paths: &[PathBuf]) -> Vec<String> {
    doc_paths
        .iter()
        .filter_map(|path| {
            if !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                || path == Path::new("docs/INDEX.md")
            {
                return None;
            }
            let rel = path.strip_prefix("docs").unwrap_or(path);
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            (!index_text.contains(&rel_str)).then_some(rel_str)
        })
        .collect()
}

#[test]
fn root_has_only_canonical_markdown_and_no_working_reports() {
    let mut root_mds: Vec<String> = files_under(".", false)
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    root_mds.sort();
    assert_eq!(
        root_mds,
        vec!["AGENT.MD", "README.md"],
        "repository root may only contain AGENT.MD and README.md; move durable docs under docs/"
    );

    let all_inputs = first_party_policy_inputs();
    for path in &all_inputs {
        assert!(
            !is_forbidden_working_markdown(path),
            "working/scratch markdown must not live in git: {}",
            path.display()
        );
    }

    let docs_files: Vec<PathBuf> = files_under("docs", true);
    let missing_from_index = docs_index_missing_entries(&read("docs/INDEX.md"), &docs_files);
    assert_eq!(
        missing_from_index,
        Vec::<String>::new(),
        "every durable document under docs/ must be indexed in docs/INDEX.md"
    );
}

#[test]
fn documentation_hygiene_rejects_working_reports_and_unindexed_docs() {
    for forbidden in [
        "AGENT_NOTES.MD",
        "RESEARCH_BRIEF.md",
        "BENCHMARK_VERIFICATION.md",
        "docs/AUDIT_REPORT.md",
        "docs/SECURITY_COMPARISON_REPORT.md",
        "docs/SESSION_NOTES.md",
        "docs/ROLLOUT_PLAN.md",
    ] {
        assert!(
            is_forbidden_working_markdown(Path::new(forbidden)),
            "{forbidden} must be rejected as a working markdown artifact"
        );
    }
    for allowed in [
        "README.md",
        "AGENT.MD",
        "docs/INDEX.md",
        "docs/specs/GOALS.md",
        "docs/contracts/UI_CONTRACT.md",
    ] {
        assert!(
            !is_forbidden_working_markdown(Path::new(allowed)),
            "{allowed} must be permitted as canonical documentation"
        );
    }
    let missing = docs_index_missing_entries(
        "- [specs/GOALS.md](specs/GOALS.md)\n",
        &[
            PathBuf::from("docs/INDEX.md"),
            PathBuf::from("docs/specs/GOALS.md"),
            PathBuf::from("docs/contracts/ORPHAN.md"),
        ],
    );
    assert_eq!(missing, vec!["contracts/ORPHAN.md"]);
}

fn source_hygiene_self_boundary(value: &str) -> bool {
    matches!(
        value,
        "opt.map"
            | "node.id"
            | "existing.id"
            | "client.post"
            | "location.pathname"
            | "document.readyState"
            | "self.page"
            | "self.ws"
            | "urllib.request"
            | "args.build"
            | "db.sqlite"
            | "co.uk"
            | "list.domains"
            | "m.name"
            | "nested.field"
            | "ast.Call"
            | "ast.Name"
            | "dec.func.id"
            | "node.name"
    )
}

fn python_or_cdp_boundary(file: &str, line: &str, value: &str) -> bool {
    dotted_call(line, value)
        || value == "location.pathname"
        || (file == "tests_blackbox/cdp_helper.py"
            && matches!(
                value,
                "urllib.request" | "self.ws" | "self.page" | "document.readyState"
            ))
        || (file == "tests_blackbox/run_blackbox.py"
            && matches!(value, "db.sqlite" | "args.build" | "127"))
        || (file == "tests_blackbox/test_api_blackbox.py"
            && matches!(value, "list.domains" | "co.uk" | "nested.field" | "m.name"))
        || value.split_once('.').is_some_and(|(domain, _)| {
            matches!(
                domain,
                "Browser" | "Emulation" | "Log" | "Page" | "Runtime" | "Target"
            )
        })
}

fn protocol_or_parser_boundary(path: &Path, line: &str, value: &str) -> bool {
    let file = path.to_str().expect("UTF-8 policy input path");
    if is_repository_filename(value) && !line.contains(&format!("://{value}")) {
        return true;
    }
    match file {
        // SVG namespace and container registry are protocol/tooling identifiers.
        "static/favicon.svg" | "docs/assets/architecture.svg" => {
            value.split('.').eq(["www", "w3", "org"]) && line.contains("xmlns=")
        }
        "Dockerfile" => {
            value.split('.').eq(["ghcr", "io"])
                && line == "FROM ghcr.io/studyfranco/docker-baseimages-debian:testing-minimal"
        }
        ".github/workflows/docker-publish.yml" => {
            (value.split('.').eq(["ghcr", "io"])
                && line.trim().strip_prefix("REGISTRY: ") == Some(value))
                || (value == "github.actor" && line.contains("${{ github.actor }}"))
                || (value == "steps.image.outputs.name"
                    && line.contains("${{ steps.image.outputs.name }}"))
        }
        ".forgejo/workflows/ci-rust.yml"
        | ".forgejo/workflows/ci-e2e.yml"
        | "docs/architecture/FILE_MAP.MD"
        | "docs/contracts/RBAC_MODEL.md" => doc_or_workflow_boundary(file, line, value),
        "Cargo.lock" => {
            let host = ["github", "com"].join(".");
            let registry = ["crates", "io"].join(".");
            (value == host || value == registry)
                && line
                    == format!(r#"source = "registry+https://{host}/rust-lang/{registry}-index""#)
        }
        "tests/query_plan_tests.rs" | "tests/rbac_and_api_tests.rs"
            if matches!(value, "v1.plain.aa" | "v1.plain.bb") =>
        {
            line.contains("signing_secret_encrypted:")
        }
        "scripts/test_dashboard.py"
        | "tests_blackbox/cdp_helper.py"
        | "tests_blackbox/run_blackbox.py"
        | "tests_blackbox/test_api_blackbox.py"
        | "tests_blackbox/test_ui_blackbox.py" => python_or_cdp_boundary(file, line, value),
        "scripts/verify_req_traceability.sh" => {
            dotted_call(line, value)
                || matches!(value, "ast.Call" | "ast.Name" | "dec.func.id" | "node.name")
        }
        "src/lib.rs" => value == "http.request" && line.contains("tracing::debug_span!"),
        "src/stream_analyzer.rs" => {
            value == "SCHILY.realsize" && line.contains("name.starts_with(")
        }
        "tests/stream_analyzer_tests.rs" => value == "TestFetchResponse.error",
        "tests/parser_and_formats_tests.rs"
            if matches!(value, "network.hostname" | "nested.indicator") =>
        {
            line.contains(r#""field""#) || line.contains(r#""json_path""#)
        }
        "AGENT.MD" | "tests/source_hygiene.rs"
            if matches!(value, "clippy.all" | "clippy.pedantic" | "package.edition") =>
        {
            true
        }
        "scripts/test_e2e.sh" => e2e_script_boundary(line, value),
        ".forgejo/workflows/update-readme-each-month.yml" | "scripts/verify_convergence.sh" => {
            matches!(value, "user.email" | "user.name") && line.contains("git config ")
                || matches!(value, "step-1.sh" | "step-2.sh") && line.contains("$fixture/")
                || (file == "scripts/verify_convergence.sh"
                    && value.split('.').eq(["ghcr", "io"])
                    && line.trim()
                        == "grep -Fxq 'FROM ghcr.io/studyfranco/docker-baseimages-debian:testing-minimal' Dockerfile &&")
        }
        ".forgejo/scripts/fetch_github_ci.py" => {
            dotted_call(line, value)
                || (value == "api.github.com" && line.contains("GITHUB_CI_API_URL"))
        }
        ".forgejo/workflows/github-ci-feedback.yml" => {
            (value == "github.event.repository.name"
                && line.contains("${{")
                && line.contains("github.event.repository.name"))
                || (value == "api.github.com" && line.contains("--api-base https://api.github.com"))
        }
        "src/decompress.rs" => value == "inner.zip" && line.contains("inner_zip.into_inner()"),
        "src/parsers/csv_parser.rs" => value == "a.sh" && line.contains("example"),
        "tests/source_hygiene.rs" if matches!(value, "example.rs" | "other.rs") => true,
        "tests/source_hygiene.rs" => source_hygiene_self_boundary(value),
        // Address classes used to prove the SSRF guard and hosts parser reject these inputs.
        "src/sync.rs" | "tests/rbac_and_api_tests.rs" => matches!(
            value.trim_matches(['[', ']']),
            "169.254.169.254" | "100.64.0.1" | "2002:7f00:1::1" | "::127.0.0.1"
        ),
        "tests/parser_and_formats_tests.rs" => {
            matches!(value, "255.255.255.255" | "::ffff:0.0.0.0" | "fe80::1")
        }
        "src/parsers/line_parsers.rs" => {
            matches!(value, "not" | "user")
                && (line.contains("not a host.example.net")
                    || line.contains("user name@auth.example.net"))
        }
        "tests/api_integration.rs" => value == "cdn." && line.contains("!html.contains"),
        _ => false,
    }
}

fn e2e_script_boundary(line: &str, value: &str) -> bool {
    dotted_call(line, value)
        || matches!(
            value,
            "action.do"
                | "group.group"
                | "bomb.zip"
                | "bootstrap-test.log"
                | "dstdomain.domains"
                | "feed-single.zip"
                | "feed.zip"
                | "list.domains"
                | "member.name"
                | "opnsense-squid.domains"
                | "truncated.zip"
                | "v6-rejected.sh"
                | "generated-master.json"
        )
}

fn doc_or_workflow_boundary(file: &str, line: &str, value: &str) -> bool {
    match file {
        ".forgejo/workflows/ci-rust.yml" | ".forgejo/workflows/ci-e2e.yml" => {
            value == "github.event.repository.name"
                && line.contains("${{ github.event.repository.name }}")
        }
        "docs/architecture/FILE_MAP.MD" => {
            value == "v1.plain" && line.contains("XChaCha20-Poly1305")
        }
        "docs/contracts/RBAC_MODEL.md" => {
            value == "caller.id" && line.contains("owner_key_id == caller.id")
        }
        _ => false,
    }
}

fn is_repository_filename(value: &str) -> bool {
    static NAMES: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
        first_party_policy_inputs()
            .iter()
            .filter_map(|path| path.file_name()?.to_str().map(str::to_owned))
            .collect()
    });
    NAMES.contains(value)
}

fn dotted_call(line: &str, value: &str) -> bool {
    line.match_indices(value)
        .any(|(start, _)| line[start + value.len()..].starts_with('('))
}

fn javascript_identifier_code(source: &str) -> String {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs())
        .with_config(TokensParserConfig)
        .parse();
    let mut code = vec![b' '; source.len()];
    for token in parsed.tokens {
        let span = token.start() as usize..token.end() as usize;
        let part = &source[span.clone()];
        if part == "."
            || part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            code[span].copy_from_slice(part.as_bytes());
        }
    }
    String::from_utf8(code).expect("ASCII JS tokens")
}

fn token_signatures() -> &'static Regex {
    static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
            r"|(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})",
            r"|(?:AKIA|ASIA)[A-Z0-9]{16}",
            r"|(?:xox[baprs]-[A-Za-z0-9-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,})",
            r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            r"|(?i:\b(?:X-API-Key|X-Signature-256):[ \t]*(?:sha256=)?[a-f0-9]{64}\b)",
            r"|(?i:\bAuthorization:[ \t]*(?:Bearer|Basic)[ \t]+[a-z0-9_+/.=-]{8,})",
        ))
    });
    &CREDENTIAL
}

fn assigned_credentials(source: &str) -> impl Iterator<Item = (usize, &str, &str)> {
    static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"(?ix)\b(?P<name>(?:[a-z0-9]+[_-])*",
            r"(?:api[_-]?key|access[_-]?key|encryption[_-]?key|master[_-]?key|enc[_-]?key|",
            r"private[_-]?key|signing[_-]?(?:key|secret)|client[_-]?secret|",
            r"password|passwd|passphrase|secret|pwd|token|credential)",
            r"(?:[_-](?:key|value|encrypted|hash|secret))?)",
            r#"["']?\s*(?::\s*(?:&str|String)\s*=|[=:])\s*"#,
            r#"(?: (?:r\x23*)?"(?P<double>[^"\r\n]*)" | '(?P<single>[^'\r\n]*)' | "#,
            r#"\x60(?P<template>[^\x60\r\n]*)\x60 | (?P<bare>[a-z0-9][a-z0-9_./+@!%*?=-]*) )"#,
        ))
    });
    ASSIGNMENT.captures_iter(source).filter_map(|capture| {
        let name = capture.name("name")?;
        let value = capture
            .name("double")
            .or_else(|| capture.name("single"))
            .or_else(|| capture.name("template"))
            .or_else(|| capture.name("bare"))?;
        if capture.name("bare").is_some() && !is_literal_assignment(source, &capture, name.start())
        {
            return None;
        }
        Some((name.start(), name.as_str(), value.as_str()))
    })
}

fn is_literal_assignment(source: &str, capture: &regex::Captures<'_>, start: usize) -> bool {
    let Some(matched) = capture.get(0) else {
        return false;
    };
    let prefix = source[..start]
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .trim();
    let tail = source[matched.end()..]
        .split('\n')
        .next()
        .unwrap_or_default()
        .trim();
    // Match unquoted env and YAML assignments, excluding program declarations and references.
    matches!(prefix, "" | "-" | "export" | "export -n" | "local")
        && (tail.is_empty() || tail.starts_with('#'))
}

fn placeholder_credential(value: &str) -> bool {
    value.is_empty()
        || value.strip_prefix('$').is_some_and(|tail| {
            tail.starts_with(|ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '{' | '_'))
        })
        || (value.starts_with('<') && value.ends_with('>'))
        || (value.starts_with("{{") && value.ends_with("}}"))
        || (value.starts_with('%') && value.ends_with('%'))
}

fn fixture_credential(path: &Path, name: &str, value: &str) -> bool {
    let file = path.to_str().unwrap_or_default();
    if ((file.contains("/test") || file.starts_with("tests/") || file.starts_with("src/"))
        && (value.starts_with("synthetic-") || value.starts_with("test-")))
        || (file == ".github/workflows/ci.yml" && value == "synthetic-database-secret")
    {
        return true;
    }
    if file == ".github/workflows/ci.yml" {
        return name == "MYSQL_RANDOM_ROOT_PASSWORD" && value == "yes";
    }
    if file == ".github/workflows/docker-publish.yml" && name == "id-token" && value == "write" {
        return true;
    }
    if file == ".forgejo/scripts/fetch_github_ci.py" && name == "token" && value == "str" {
        return true;
    }
    if file == "tests/rbac_and_api_tests.rs"
        && name == "signing_secret_encrypted"
        && value.strip_prefix("v1.plain.") == Some("aa")
    {
        return true;
    }
    if file.starts_with("tests/") {
        return match name {
            "MASTER_KEY" => value == "a1".repeat(32),
            "MASTER_SECRET" => value == "b2".repeat(32),
            "ENC_KEY" => value == "0f1e2d3c4b5a6978".repeat(4),
            _ => false,
        };
    }
    false
}

fn credential_violations<'a>(path: &'a Path, source: &'a str) -> impl Iterator<Item = usize> + 'a {
    token_signatures()
        .find_iter(source)
        .map(|value| value.start())
        .chain(
            assigned_credentials(source)
                .filter(|&(_, name, value)| {
                    !placeholder_credential(value) && !fixture_credential(path, name, value)
                })
                .map(|(offset, _, _)| offset),
        )
}

fn first_party_policy_inputs() -> BTreeSet<PathBuf> {
    let output = std::process::Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .current_dir(repo_path(""))
        .output();
    if let Ok(output) = output
        && output.status.success()
    {
        return String::from_utf8(output.stdout)
            .expect("UTF-8 repository paths")
            .split_terminator('\0')
            .map(PathBuf::from)
            .filter(|path| {
                !path.starts_with("vendor")
                    && path != Path::new("docs/licenses/GPL-3.0.txt")
                    && !path.components().any(|c| c.as_os_str() == "__pycache__")
                    && path.extension().is_none_or(|ext| ext != "pyc")
            })
            .collect();
    }
    // Source distributions may omit Git metadata.
    source_distribution_policy_inputs()
}

fn source_distribution_policy_inputs() -> BTreeSet<PathBuf> {
    let mut inputs: BTreeSet<_> = files_under(".", false)
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                || matches!(
                    path.to_str(),
                    Some(
                        "Cargo.lock"
                            | "Cargo.toml"
                            | "Dockerfile"
                            | "docker-compose.yml"
                            | "LICENSE"
                    )
                )
        })
        .collect();
    for dir in [
        "src",
        "tests",
        "tests_blackbox",
        "static",
        "scripts",
        "docs",
        ".agents",
        ".cargo",
        ".github/workflows",
        ".forgejo/workflows",
        ".githooks",
    ] {
        inputs.extend(files_under(dir, true).into_iter().filter(|path| {
            path != Path::new("docs/licenses/GPL-3.0.txt")
                && (path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("md")
                            || matches!(
                                ext,
                                "rs" | "js"
                                    | "mjs"
                                    | "css"
                                    | "html"
                                    | "svg"
                                    | "sh"
                                    | "py"
                                    | "yml"
                                    | "yaml"
                                    | "toml"
                                    | "txt"
                                    | "env"
                            )
                    })
                    || path == Path::new(".githooks/pre-push"))
        }));
    }
    inputs
}

#[test]
fn first_party_files_use_reserved_placeholders_and_no_credentials() {
    let mut violations = Vec::new();
    for path in first_party_policy_inputs() {
        let bytes = std::fs::read(repo_path(path.to_str().expect("UTF-8 path")))
            .expect("read policy input");
        let source = String::from_utf8_lossy(&bytes);
        let code = match path.extension().and_then(|extension| extension.to_str()) {
            Some("rs") => Some(rust_source(&source).code),
            Some("js" | "mjs") => Some(javascript_identifier_code(&source)),
            _ => None,
        };
        let mut start = 0;
        let mut inside_policy_definition = false;
        for (index, record) in source.split_inclusive('\n').enumerate() {
            let line = record.trim_end_matches(['\r', '\n']);
            let code_line = code
                .as_deref()
                .and_then(|code| code.get(start..start + line.len()));
            start += record.len();
            if path == Path::new("tests/source_hygiene.rs") {
                if line.starts_with("fn protocol_or_parser_boundary(") {
                    inside_policy_definition = true;
                }
                if line.starts_with("fn is_repository_filename(") {
                    inside_policy_definition = false;
                }
            }
            if inside_policy_definition {
                continue;
            }
            let endpoints: BTreeSet<_> = production_endpoints(line, code_line)
                .into_iter()
                .filter(|value| !protocol_or_parser_boundary(&path, line, value))
                .collect();
            if !endpoints.is_empty() {
                violations.push(format!(
                    "{}:{} has non-placeholder endpoints: {endpoints:?}",
                    path.display(),
                    index + 1
                ));
            }
        }
        for offset in credential_violations(&path, &source) {
            let line = source[..offset].split('\n').count();
            violations.push(format!(
                "{}:{line} matches a credential pattern",
                path.display()
            ));
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

#[test]
fn credential_hygiene_detects_synthetic_token_shapes() {
    let fixture = Path::new("config.env");
    for synthetic in [
        ["-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----"].concat(),
        ["ghp_", &"x".repeat(35)].concat(),
        ["AKIA", &"2".repeat(16)].concat(),
        ["X-API-", "Key: ", &"12".repeat(32)].concat(),
        ["X-Signature-256: sha256=", &"34".repeat(32)].concat(),
        ["DNS_LIST_ENCRYPTION_", "KEY = \"", &"56".repeat(32), "\""].concat(),
        [
            "const OAUTH_",
            "CLIENT_SECRET: &str =\n",
            "\"value-with-digits-42\";",
        ]
        .concat(),
        ["APP_PAS", "SWORD: cleartext-fixture-value"].concat(),
        ["ACCESS_", "TOKEN=direct-value"].concat(),
        ["Authorization: Bear", "er ", "non-empty-fixture"].concat(),
        [
            "eyJ",
            &"z".repeat(12),
            ".",
            &"x".repeat(12),
            ".",
            &"y".repeat(12),
        ]
        .concat(),
    ] {
        assert!(credential_violations(fixture, &synthetic).next().is_some());
    }
    assert_eq!(
        credential_violations(fixture, "Authorization: Bearer <placeholder>").count(),
        0
    );
}

#[test]
fn documentation_policy_detects_non_placeholder_endpoints() {
    // Probe immediately outside each documentation range and at DNS label boundaries.
    let first_v4 = std::net::Ipv4Addr::new(192, 0, 2, 0);
    let outside_v4 = std::net::Ipv4Addr::from_bits(first_v4.to_bits() - 1);
    let first_v6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0);
    let outside_v6 = std::net::Ipv6Addr::from_bits(first_v6.to_bits() - 1);
    for forbidden in [
        format!("http://{}-alias", "localhost"),
        format!("outside{}", "example.org"),
        outside_v4.to_string(),
        outside_v6.to_string(),
        ["outside", "store"].join("."),
        ["outside", "museum"].join("."),
        ["outside", "za"].join("."),
        ["outside", "xn--p1ai"].join("."),
        ["outside", "unregistered"].join("."),
        ["outside", "shop"].join("[.]"),
        format!("\"{}\"", ["outside", "prod"].join(".")),
    ] {
        assert_ne!(
            production_endpoints(&forbidden, None),
            [] as [&str; 0],
            "{forbidden}"
        );
    }
    assert_eq!(
        production_endpoints(
            "https://feeds.example.org, 203.0.113.4, http://[::1]:3005, [2001:db8::1], zone.test, url.invalid",
            None
        ),
        [] as [&str; 0]
    );
}

#[test]
fn in_repo_skill_is_valid_linked_and_uses_placeholder_endpoints() {
    let skill_rel = ".agents/skills/use-dns-list/SKILL.md";
    assert!(repo_path(skill_rel).is_file(), "missing {skill_rel}");
    let skill = read(skill_rel);
    assert!(
        skill.starts_with("---\n"),
        "{skill_rel} must start with YAML frontmatter"
    );
    let frontmatter = skill
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .expect("closing YAML frontmatter delimiter")
        .0;
    assert!(
        frontmatter
            .lines()
            .any(|line| line.trim() == "name: use-dns-list"),
        "{skill_rel} frontmatter must declare name: use-dns-list"
    );
    assert!(
        frontmatter
            .lines()
            .any(|line| line.starts_with("description:")
                && !line["description:".len()..].trim().is_empty()),
        "{skill_rel} frontmatter must declare a non-empty description"
    );

    for document in ["AGENT.MD", "README.md", "docs/specs/GOALS.md"] {
        assert!(
            read(document).contains(skill_rel),
            "{document} must link to {skill_rel}"
        );
    }

    let violations: Vec<_> = skill
        .lines()
        .flat_map(|line| {
            production_endpoints(line, None)
                .into_iter()
                .filter(move |value| {
                    !protocol_or_parser_boundary(Path::new(skill_rel), line, value)
                })
        })
        .collect();
    assert_eq!(
        violations,
        [] as [&str; 0],
        "{skill_rel} has non-placeholder endpoints: {violations:?}"
    );
}

/// Returns the non-comment, non-empty lines of a Compose file with inline comments removed.
fn compose_lines(source: &str) -> Vec<String> {
    source
        .lines()
        .map(|line| {
            line.split_once(" #")
                .map_or(line, |(code, _comment)| code)
                .trim_end()
                .to_owned()
        })
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect()
}

/// Collects the `- item` entries (or `key:` child names) directly under a `networks:` header at
/// exactly `indent` spaces, stopping at the first line that is not nested deeper than the header.
fn networks_children(lines: &[String], indent: usize) -> Vec<String> {
    let header = format!("{}networks:", " ".repeat(indent));
    let Some(start) = lines.iter().position(|line| *line == header) else {
        return Vec::new();
    };
    lines[start + 1..]
        .iter()
        .take_while(|line| line.len() - line.trim_start().len() > indent)
        .filter(|line| line.len() - line.trim_start().len() == indent + 2)
        .map(|line| {
            let item = line.trim();
            item.strip_prefix("- ")
                .unwrap_or(item)
                .trim_end_matches(':')
                .trim()
                .to_owned()
        })
        .collect()
}

#[test]
fn compose_attaches_dns_list_solely_to_the_external_ext_network() {
    let compose = read("docker-compose.yml");
    let lines = compose_lines(&compose);

    // The single service joins exactly `ext`; `isolate` (air-gapped) must never appear.
    assert_eq!(
        networks_children(&lines, 4),
        ["ext"],
        "simply-dns-list must attach solely to `ext` (upstream feed egress)"
    );
    // Top-level network definitions: only the pre-existing external `ext` network.
    assert_eq!(networks_children(&lines, 0), ["ext"]);
    let top_level_start = lines
        .iter()
        .position(|line| line == "networks:")
        .expect("top-level networks block");
    let top_level: Vec<&str> = lines[top_level_start + 1..]
        .iter()
        .take_while(|line| line.starts_with(' '))
        .map(|line| line.trim())
        .collect();
    assert_eq!(top_level, ["ext:", "external: true"]);

    let lowered = lines.join("\n").to_ascii_lowercase();
    for forbidden in [
        "isolate",
        "network_mode",
        "internal: true",
        "driver:",
        "ports:",
    ] {
        assert!(
            !lowered.contains(forbidden),
            "docker-compose.yml must not contain `{forbidden}`"
        );
    }
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.len() - line.trim_start().len() == 2 && line.ends_with(':'))
            .count(),
        3,
        "one service, one external network and one encryption secret are expected"
    );
}

#[test]
fn compose_policy_parser_detects_isolate_and_missing_external_flag() {
    let bad = compose_lines(
        "services:\n  svc:\n    networks:\n      - ext\n      - isolate\nnetworks:\n  ext:\n    external: true\n",
    );
    assert_eq!(networks_children(&bad, 4), ["ext", "isolate"]);
    let good = compose_lines(
        "services:\n  svc:\n    # networks:\n    networks:\n      - ext # inline\nnetworks:\n  ext:\n    external: true\n",
    );
    assert_eq!(networks_children(&good, 4), ["ext"]);
    assert_eq!(networks_children(&good, 0), ["ext"]);
}

#[test]
fn documentation_states_ext_only_and_the_fw_rules_manager_gateway_topology() {
    let only_to_ext = regex(r"(?i)\battach(?:es)?\b[^.]*\bonly to `ext`");
    for document in [
        "README.md",
        "AGENT.MD",
        "docs/specs/GOALS.md",
        ".agents/skills/use-dns-list/SKILL.md",
    ] {
        let flattened = read(document)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            only_to_ext.is_match(&flattened),
            "{document} must state that simply_dns_list attaches only to `ext`"
        );
        for required in [
            "`ext`",
            "`isolate`",
            "Internet",
            "`FORWARD`",
            "`simply_fw_rules_manager`",
        ] {
            assert!(
                flattened.contains(required),
                "{document} must document {required} in the ext/isolate gateway topology"
            );
        }
        assert!(
            !regex(r"(?i)attach(?:es)?[^.]*only to `isolate`").is_match(&flattened),
            "{document} must never place simply_dns_list on `isolate`"
        );
    }
}
