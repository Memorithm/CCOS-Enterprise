//! Lossless passages and the terms they are indexed by.

use std::ops::Range;

use serde::{Deserialize, Serialize};
use unicode_normalization::char::{decompose_canonical, is_combining_mark};

/// Longest indexed term; longer runs are cut.
const MAX_TERM: usize = 64;
/// Characters of the stem that a longer word also gives.
const STEM: usize = 5;
/// Starts a stem, and never a word.
const STEM_MARK: char = '~';
/// No passage is longer.
pub(crate) const MAX_PASSAGE: usize = 2000;
const TARGET_PASSAGE: usize = 1400;
const MIN_PASSAGE: usize = 500;
/// Longest line kept as a title or heading.
const MAX_HEADING: usize = 200;

/// Call `each` with every index term of `text`, in order.
///
/// Terms are lower-cased runs of letters and digits without accents, with
/// regular English and French plurals reduced. Words written together, such as
/// `getUserName` or `sha256`, also give their parts. Scripts written without
/// spaces give overlapping pairs of characters.
///
/// A longer word is followed by its [stem](is_stem): its first letters, which
/// bring together forms such as `fonda`, `fondateur` and `fondation`.
pub(crate) fn for_each_term(text: &str, mut each: impl FnMut(&[u8])) {
    let mut word = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(char::is_alphanumeric) {
        rest = &rest[start..];
        let unspaced = rest.chars().next().is_some_and(is_unspaced);
        let end = rest
            .find(|c: char| !continues_word(c) || is_unspaced(c) != unspaced)
            .unwrap_or(rest.len());
        let run = &rest[..end];
        rest = &rest[end..];
        if unspaced {
            character_pairs(run, &mut each);
            continue;
        }
        whole_and_parts(run, &mut word, &mut each);
    }
}

fn continues_word(c: char) -> bool {
    c.is_alphanumeric() || is_combining_mark(c)
}

/// Scripts whose words are not separated by spaces.
fn is_unspaced(c: char) -> bool {
    matches!(u32::from(c),
        0x0E00..=0x0EFF      // Thai, Lao
        | 0x1000..=0x109F    // Myanmar
        | 0x1100..=0x11FF    // Hangul jamo
        | 0x1780..=0x17FF    // Khmer
        | 0x3005..=0x3007
        | 0x3040..=0x30FF    // Hiragana, Katakana
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF    // Han
        | 0xAC00..=0xD7AF    // Hangul syllables
        | 0xF900..=0xFAFF
        | 0x20000..=0x3FFFF)
}

fn character_pairs(run: &str, each: &mut impl FnMut(&[u8])) {
    let starts: Vec<usize> = run
        .char_indices()
        .map(|(start, _)| start)
        .chain([run.len()])
        .collect();
    if starts.len() == 2 {
        each(run.as_bytes());
    }
    for pair in starts.windows(3) {
        each(&run.as_bytes()[pair[0]..pair[2]]);
    }
}

fn whole_and_parts(run: &str, word: &mut String, each: &mut impl FnMut(&[u8])) {
    term(run, word, each);
    // Parts of a compound: `getUserName`, `sha256`, `COVID19`.
    let mut boundaries = [0usize; 6];
    let mut count = 0;
    let mut previous: Option<char> = None;
    for (at, c) in run.char_indices() {
        let split = previous.is_some_and(|p| {
            (p.is_lowercase() && c.is_uppercase()) || (p.is_numeric() != c.is_numeric())
        });
        previous = Some(c);
        if split {
            if count == boundaries.len() {
                // Not a compound word but an identifier such as a hash.
                return;
            }
            boundaries[count] = at;
            count += 1;
        }
    }
    let mut start = 0;
    for end in boundaries[..count].iter().copied().chain([run.len()]) {
        let part = &run[start..end];
        if count > 0 && part.len() > 1 {
            term(part, word, each);
        }
        start = end;
    }
}

fn term(run: &str, word: &mut String, each: &mut impl FnMut(&[u8])) {
    word.clear();
    if run.is_ascii() {
        let kept = &run[..run.len().min(MAX_TERM)];
        word.push_str(kept);
        word.make_ascii_lowercase();
    } else {
        for c in run.chars().flat_map(char::to_lowercase) {
            fold(c, word);
            if word.len() > MAX_TERM {
                word.pop();
                break;
            }
        }
    }
    singular(word);
    if word.is_empty() {
        return;
    }
    each(word.as_bytes());
    if let Some((end, _)) = word.char_indices().nth(STEM) {
        if word.chars().all(char::is_alphabetic) {
            word.truncate(end);
            word.insert(0, STEM_MARK);
            each(word.as_bytes());
        }
    }
}

/// Whether a term is the beginning of the word before it.
pub(crate) fn is_stem(term: &[u8]) -> bool {
    term.first() == Some(&(STEM_MARK as u8))
}

/// Append `c` without its accents, for alphabets where they are optional.
fn fold(c: char, out: &mut String) {
    match c {
        'œ' => out.push_str("oe"),
        'æ' => out.push_str("ae"),
        'ß' => out.push_str("ss"),
        'ø' => out.push('o'),
        'đ' | 'ð' => out.push('d'),
        'ł' => out.push('l'),
        'ı' => out.push('i'),
        '\u{0300}'..='\u{036F}' => {}
        '\u{00C0}'..='\u{058F}' | '\u{1E00}'..='\u{1FFF}' => decompose_canonical(c, |part| {
            if !is_combining_mark(part) {
                out.push(part);
            }
        }),
        _ => out.push(c),
    }
}

/// Reduce the regular plurals of English and French.
fn singular(word: &mut String) {
    let bytes = word.as_bytes();
    if bytes.len() < 4 || !bytes.iter().all(u8::is_ascii_lowercase) {
        return;
    }
    let (length, suffix) =
        if word.ends_with("ies") && !matches!(bytes[bytes.len() - 4], b'a' | b'e') {
            (bytes.len() - 3, "y")
        } else if word.ends_with("eaux") {
            (bytes.len() - 1, "")
        } else if word.ends_with("aux") && bytes.len() > 4 {
            (bytes.len() - 2, "l")
        } else if word.ends_with('s') && !matches!(bytes[bytes.len() - 2], b's' | b'u' | b'i') {
            (bytes.len() - 1, "")
        } else {
            return;
        };
    word.truncate(length);
    word.push_str(suffix);
}

/// Cut `text` into consecutive ranges that cover it entirely, each at most
/// [`MAX_PASSAGE`] bytes, preferably at a heading, a paragraph or a sentence.
pub(crate) fn passages(text: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    while text.len() - start > MAX_PASSAGE {
        let end = start + best_cut(&text[start..]);
        ranges.push(start..end);
        start = end;
    }
    if start < text.len() {
        ranges.push(start..text.len());
    }
    ranges
}

/// Offset of the best cut in a text longer than [`MAX_PASSAGE`].
fn best_cut(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut hard = MAX_PASSAGE;
    while !text.is_char_boundary(hard) {
        hard -= 1;
    }
    let mut best = (f32::MIN, hard);
    for at in MIN_PASSAGE..=hard {
        // `at` follows the separator, so that a passage starts with a word.
        let strength = match bytes[at - 1] {
            b'\n' if bytes[at] == b'#' => 1.6,
            b'\n' if bytes[at - 2] == b'\n' => 1.0,
            b'\n' => 0.6,
            b' ' | b'\t' => match bytes[at - 2] {
                b'.' | b'!' | b'?' | b';' | b':' => 0.4,
                _ => 0.0,
            },
            // The last byte of an ideographic full stop.
            0x82 if bytes[at - 3..].starts_with("。".as_bytes()) => 0.4,
            _ => continue,
        };
        let distance = at.abs_diff(TARGET_PASSAGE) as f32 / TARGET_PASSAGE as f32;
        let score = strength - distance;
        if score > best.0 {
            best = (score, at);
        }
    }
    best.1
}

/// Title and Markdown headings in force while a source is read.
///
/// They are indexed with every passage under them, so that a passage is found
/// by the subject its section announces.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Outline {
    title: Option<String>,
    headings: Vec<(usize, String)>,
    /// Inside a fenced code block, `#` starts a comment.
    fenced: bool,
}

impl Outline {
    /// Take the headings at the top of a passage into account, before its text.
    /// Returns where the rest starts, and the offset of the last heading read.
    pub(crate) fn enter(&mut self, passage: &str) -> (usize, Option<usize>) {
        self.follow(passage, true)
    }

    /// Take a text into account, up to its first plain line if `stop` is set.
    fn follow(&mut self, text: &str, stop: bool) -> (usize, Option<usize>) {
        let mut at = 0;
        let mut last = None;
        for line in text.split_inclusive('\n') {
            let content = line.trim();
            let heading = (!self.fenced).then(|| heading(content)).flatten();
            if let Some((level, heading)) = heading {
                self.headings.retain(|(other, _)| *other < level);
                self.headings.push((level, heading.to_owned()));
                last = Some(at);
            } else if !content.is_empty() {
                if stop {
                    break;
                }
                if content.starts_with("```") || content.starts_with("~~~") {
                    self.fenced = !self.fenced;
                }
                if self.title.is_none() {
                    // An empty title says that the source does not start with one.
                    let title = Some(content).filter(|line| line.len() <= MAX_HEADING);
                    self.title = Some(title.unwrap_or_default().to_owned());
                }
            }
            at += line.len();
        }
        (at, last)
    }

    /// Take the rest of a passage into account, for the ones after it. Returns
    /// the offset of its last heading.
    pub(crate) fn leave(&mut self, rest: &str) -> Option<usize> {
        self.follow(rest, false).1
    }

    /// Text that gives context to the passages that follow.
    pub(crate) fn context(&self) -> impl Iterator<Item = &str> {
        self.title
            .as_deref()
            .into_iter()
            .chain(self.headings.iter().map(|(_, text)| text.as_str()))
    }
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let text = line.trim_start_matches('#');
    let level = line.len() - text.len();
    let text = text.trim();
    ((1..=6).contains(&level)
        && line.as_bytes()[level..].first() == Some(&b' ')
        && !text.is_empty()
        && text.len() <= MAX_HEADING)
        .then_some((level, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(text: &str) -> (Vec<String>, Vec<String>) {
        let mut found = Vec::new();
        for_each_term(text, |term| {
            found.push(String::from_utf8(term.to_vec()).unwrap());
        });
        found
            .into_iter()
            .partition(|term| !is_stem(term.as_bytes()))
    }

    fn terms(text: &str) -> Vec<String> {
        split(text).0
    }

    #[test]
    fn long_words_also_give_a_stem() {
        let stems = |text| split(text).1;
        assert_eq!(stems("Fondation, fondateurs"), ["~fonda", "~fonda"]);
        assert_eq!(stems("жизненный"), ["~жизне"]);
        assert!(stems("fonda sha256 東京都庁前駅").is_empty());
    }

    #[test]
    fn terms_ignore_case_accents_and_regular_plurals() {
        assert_eq!(
            terms("L'Été à Orléans : ÉTÉS, œuvres, cœur"),
            ["l", "ete", "a", "orlean", "ete", "oeuvre", "coeur"]
        );
        // The same word, composed or decomposed.
        assert_eq!(terms("caf\u{e9}"), terms("cafe\u{301}"));
        assert_eq!(
            terms("Policies cats buses class analysis"),
            ["policy", "cat", "buse", "class", "analysis"]
        );
        assert_eq!(terms("bureaux journaux"), ["bureau", "journal"]);
        assert_eq!(terms("Ёлка и йод"), terms("Елка и иод"));
        assert_eq!(terms("... --- \n"), Vec::<String>::new());
    }

    #[test]
    fn compounds_give_their_parts_and_long_runs_are_cut() {
        assert_eq!(terms("getUserName"), ["getusername", "get", "user", "name"]);
        assert_eq!(terms("COVID19"), ["covid19", "covid", "19"]);
        assert_eq!(terms("snake_case-id v2"), ["snake", "case", "id", "v2"]);
        let hash = "a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718";
        assert_eq!(terms(hash), [hash]);
        assert_eq!(terms(&"x".repeat(5000)), ["x".repeat(MAX_TERM)]);
        assert!(terms(&"é".repeat(5000))[0].len() <= MAX_TERM);
    }

    #[test]
    fn unspaced_scripts_give_character_pairs() {
        assert_eq!(terms("東京都 API"), ["東京", "京都", "api"]);
        assert_eq!(terms("日"), ["日"]);
        assert_eq!(terms("한국어"), ["한국", "국어"]);
    }

    #[test]
    fn passages_cover_the_text_and_prefer_natural_cuts() {
        let paragraph = "A sentence of moderate length that says something. ".repeat(12);
        let text =
            format!("# One\n\n{paragraph}\n\n{paragraph}\n\n# Two\n\n{paragraph}\n\n{paragraph}");
        let cuts = passages(&text);
        assert!(cuts.len() > 1);
        assert!(text[cuts[1].clone()].starts_with("# Two"));
        for awkward in [
            text,
            "x".repeat(10_000),
            "é".repeat(5_000),
            "漢字。".repeat(3_000),
            "a\n".repeat(4_000),
            String::new(),
            "\n\n\n".repeat(2_000),
        ] {
            let cuts = passages(&awkward);
            let mut at = 0;
            for cut in &cuts {
                assert_eq!(cut.start, at);
                assert!(!cut.is_empty() && cut.len() <= MAX_PASSAGE);
                assert!(awkward.is_char_boundary(cut.end));
                at = cut.end;
            }
            assert_eq!(at, awkward.len());
        }
    }

    #[test]
    fn headings_apply_to_what_follows() {
        let mut outline = Outline::default();
        let context = |outline: &Outline| outline.context().collect::<Vec<_>>().join(" > ");
        let first = "Handbook\n\n# Refunds\ntext\n";
        assert_eq!(outline.enter(first), (0, None));
        assert_eq!(context(&outline), "");
        assert_eq!(outline.leave(first), Some(10));
        assert_eq!(context(&outline), "Handbook > Refunds");
        let second = "## Delay\n\nThirty days.\n";
        assert_eq!(outline.enter(second), (10, Some(0)));
        assert_eq!(context(&outline), "Handbook > Refunds > Delay");
        assert_eq!(outline.leave(&second[10..]), None);
        outline.leave("```sh\n# a comment\n```\n# Returns\n#hashtag\n");
        assert_eq!(context(&outline), "Handbook > Returns");
        outline.leave("```\n");
        assert_eq!(outline.enter("# still code\n"), (0, None));
    }
}
