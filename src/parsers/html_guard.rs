//! Guard detecting HTML error pages, XML feeds, and anti-bot challenge responses before parsing.

use super::ParseError;

const CHALLENGE_MARKERS: [&[u8]; 2] = [
    b"cf-browser-verification",
    b"attention required! | cloudflare",
];

#[derive(Clone, Copy, Default)]
enum LineState {
    #[default]
    Start,
    Slash,
    Comment,
    TagStart,
    InlineTagStart,
    ClosingTagStart,
    TagName(Option<usize>),
    PreTail,
    Body,
}

/// Scans document structure across chunks while retaining only the current line state.
#[derive(Default)]
pub(crate) struct MarkupScanner {
    line: LineState,
    challenge_progress: [usize; CHALLENGE_MARKERS.len()],
}

impl MarkupScanner {
    pub(crate) const fn new() -> Self {
        Self {
            line: LineState::Start,
            challenge_progress: [0; CHALLENGE_MARKERS.len()],
        }
    }

    pub(crate) fn scan(&mut self, chars: impl IntoIterator<Item = char>) -> Result<(), ParseError> {
        for ch in chars {
            if matches!(ch, '\n' | '\r') && !matches!(self.line, LineState::TagName(_)) {
                *self = Self::new();
                continue;
            }
            self.line = match self.line {
                LineState::Start => match ch {
                    '#' | '!' | ';' => LineState::Comment,
                    '/' => LineState::Slash,
                    '<' => LineState::TagStart,
                    '\u{feff}' => LineState::Start,
                    ch if ch.is_whitespace() => LineState::Start,
                    _ => LineState::Body,
                },
                LineState::Slash if ch == '/' => LineState::Comment,
                LineState::InlineTagStart
                    if ch.is_alphabetic() || matches!(ch, '_' | ':' | '/') =>
                {
                    return Err(ParseError::HtmlResponseDetected);
                }
                LineState::InlineTagStart | LineState::TagStart if matches!(ch, '!' | '?') => {
                    return Err(ParseError::HtmlResponseDetected);
                }
                LineState::TagStart if ch == '/' => LineState::ClosingTagStart,
                LineState::TagStart | LineState::ClosingTagStart
                    if ch.is_alphabetic() || matches!(ch, '_' | ':') =>
                {
                    LineState::TagName(ch.eq_ignore_ascii_case(&'p').then_some(1))
                }
                LineState::TagName(Some(3)) if ch == '>' => LineState::PreTail,
                LineState::TagName(_) if matches!(ch, '>' | '/') || ch.is_ascii_whitespace() => {
                    return Err(ParseError::HtmlResponseDetected);
                }
                LineState::TagName(pre) => LineState::TagName(
                    pre.filter(|&pos| {
                        b"pre"
                            .get(pos)
                            .is_some_and(|&byte| ch.eq_ignore_ascii_case(&char::from(byte)))
                    })
                    .map(|pos| pos + 1),
                ),
                LineState::PreTail if !ch.is_whitespace() => {
                    return Err(ParseError::HtmlResponseDetected);
                }
                LineState::Comment | LineState::PreTail => self.line,
                _ if ch == '<' => LineState::InlineTagStart,
                _ => LineState::Body,
            };
            if !matches!(self.line, LineState::Comment) {
                self.scan_challenge(ch)?;
            }
        }
        Ok(())
    }

    fn scan_challenge(&mut self, ch: char) -> Result<(), ParseError> {
        let lower = ch.to_ascii_lowercase();
        for (marker, progress) in CHALLENGE_MARKERS
            .into_iter()
            .zip(&mut self.challenge_progress)
        {
            if lower == char::from(marker[*progress]) {
                *progress += 1;
                if *progress == marker.len() {
                    *progress = 0;
                    return Err(ParseError::HtmlResponseDetected);
                }
            } else if *progress > 0
                && marker[*progress - 1] == marker[0]
                && lower == char::from(marker[1])
            {
                // A mismatched byte can complete a new two-character prefix.
                *progress = 2;
            } else {
                // Neither marker contains its first two characters again, so
                // no longer prefix can overlap a mismatch.
                *progress = usize::from(lower == char::from(marker[0]));
            }
        }
        Ok(())
    }
}

/// Inspects non-comment lines of `text` and rejects HTML/XML/challenge documents so
/// upstream outage pages never overwrite Last-Known-Good snapshots.
///
/// Bare `<pre>` / `</pre>` wrappers around plain-text URL lists (without `<html>`/`<head>`/`<body>`)
/// are intentionally permitted and skipped by line parsers.
///
/// # Errors
/// Returns [`ParseError::HtmlResponseDetected`] when HTML or XML document structure is found.
pub fn reject_if_html(text: &str) -> Result<(), ParseError> {
    MarkupScanner::new().scan(text.chars())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_inline_openers_across_chunk_boundaries() {
        for tag in ["<html>", "<script", "<svg/>", "<?xml"] {
            let mut scanner = MarkupScanner::new();
            assert_eq!(scanner.scan("ok.example.test\nerror: <".chars()), Ok(()));
            assert_eq!(
                scanner.scan(tag[1..].chars()),
                Err(ParseError::HtmlResponseDetected)
            );
        }
    }

    #[test]
    fn rejects_html_documents_and_allows_bare_pre_wrappers() {
        let html = "<!DOCTYPE html>\n<html><head><title>502 Bad Gateway</title></head><body>error</body></html>";
        assert_eq!(reject_if_html(html), Err(ParseError::HtmlResponseDetected));

        let pre_wrapped = "<pre>\nPlain text URL list\nhttp://malware.example.com/a.exe\n</pre>\n";
        assert_eq!(reject_if_html(pre_wrapped), Ok(()));

        for markup in [
            "<svg xmlns=\"https://example.org/ns/svg\"><text>svg-leak.example.com</text></svg>",
            "<unfamiliar-root>\nxml-leak.example.org\n</unfamiliar-root>",
            "<?xml version=\"1.0\"?><root>xml-leak.example.org</root>",
            "<rss version=\"2.0\"><channel><title>rss-leak.example.net</title></channel></rss>",
            "<feed xmlns=\"https://example.org/ns/atom\"><title>atom-leak.example.com</title></feed>",
        ] {
            assert_eq!(
                reject_if_html(markup),
                Err(ParseError::HtmlResponseDetected),
                "markup {markup:?} must be rejected"
            );
        }
    }
}
