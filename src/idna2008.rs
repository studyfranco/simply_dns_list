//! RFC 5892 code-point and context checks for internationalized DNS labels.

use std::sync::LazyLock;

use icu_properties::{CodePointMapData, props::Script};
use unicode_normalization::is_nfc;

static VALID_RANGES: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| {
    include_str!("idna2008_data.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (start, end) = line.split_once(' ')?;
            Some((
                u32::from_str_radix(start, 16).ok()?,
                u32::from_str_radix(end, 16).ok()?,
            ))
        })
        .collect()
});

fn valid_code_point(ch: char) -> bool {
    let code = u32::from(ch);
    let i = VALID_RANGES.partition_point(|&(_, end)| end < code);
    VALID_RANGES.get(i).is_some_and(|&(start, _)| start <= code)
}

fn valid_context(ch: char, before: &str, after: &str, label: &str) -> bool {
    let scripts = CodePointMapData::<Script>::new();
    match ch {
        '\u{b7}' => before.ends_with('l') && after.starts_with('l'),
        '\u{375}' => after.starts_with(|next| scripts.get(next) == Script::Greek),
        '\u{5f3}' | '\u{5f4}' => before.ends_with(|prev| scripts.get(prev) == Script::Hebrew),
        '\u{30fb}' => label.chars().any(|c| {
            matches!(
                scripts.get(c),
                Script::Han | Script::Hiragana | Script::Katakana
            )
        }),
        '\u{660}'..='\u{669}' => !label.contains(|c| matches!(c, '\u{6f0}'..='\u{6f9}')),
        '\u{6f0}'..='\u{6f9}' => !label.contains(|c| matches!(c, '\u{660}'..='\u{669}')),
        // UTS #46 strict conversion below enforces ContextJ and bidi constraints.
        _ => true,
    }
}

fn valid_unicode_label(label: &str) -> bool {
    is_nfc(label)
        && label.char_indices().all(|(index, ch)| {
            valid_code_point(ch)
                && valid_context(ch, &label[..index], &label[index + ch.len_utf8()..], label)
        })
}

pub(crate) fn domain_to_ascii(lowercase: &str) -> Option<String> {
    for label in lowercase.split('.') {
        if let Some(punycode) = label.strip_prefix("xn--") {
            let decoded = idna::punycode::decode_to_string(punycode)?;
            if decoded.is_ascii() || !valid_unicode_label(&decoded) {
                return None;
            }
        } else if !label.is_ascii() && !valid_unicode_label(label) {
            return None;
        }
    }
    idna::domain_to_ascii_strict(lowercase).ok()
}
