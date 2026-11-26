//! Text normalisation for keyword-based rules.
//!
//! Lure messages are easy to disguise from a naive substring matcher: full-width letters,
//! zero-width characters, Cyrillic/Greek look-alikes, `t e l e g r a m`, `t.e.l.e.g.r.a.m`.
//! [`fold`] undoes those tricks so the keyword lists can stay simple, and [`contains_term`] adds
//! word boundaries so `install` no longer fires on `installation`.
//!
//! This is deliberately small and dependency-free. It is a speed bump, not a guarantee: a
//! determined attacker can still phrase a lure the lists do not know.

/// Characters that render as nothing (or reorder text) and are only useful for hiding keywords.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                    // soft hyphen
        | '\u{200B}'..='\u{200F}'     // zero-width space/joiners, LRM/RLM
        | '\u{202A}'..='\u{202E}'     // bidi embedding/override
        | '\u{2060}'..='\u{2064}'     // word joiner, invisible operators
        | '\u{2066}'..='\u{2069}'     // bidi isolates
        | '\u{FEFF}') // BOM / zero-width no-break space
}

/// Common Cyrillic and Greek letters that look like Latin ones (input is already lowercased).
pub(super) fn latin_lookalike(c: char) -> char {
    match c {
        'а' | 'α' => 'a',
        'в' => 'b',
        'с' | 'ϲ' => 'c',
        'ԁ' => 'd',
        'е' | 'ё' | 'ε' => 'e',
        'һ' => 'h',
        'і' | 'ї' | 'ι' => 'i',
        'ј' => 'j',
        'к' | 'κ' => 'k',
        'ӏ' => 'l',
        'м' => 'm',
        'н' => 'h',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'ѕ' => 's',
        'т' | 'τ' => 't',
        'υ' => 'u',
        'ν' => 'v',
        'х' | 'χ' => 'x',
        'у' => 'y',
        other => other,
    }
}

fn is_separator(c: char) -> bool {
    matches!(c, '.' | '-' | '_' | '*')
}

/// `t.e.l.e.g.r.a.m` / `t-e-l-e-g-r-a-m` -> `telegram` (one letter between each separator).
fn undot(token: &str) -> Option<String> {
    let chars: Vec<char> = token.trim_end_matches(is_separator).chars().collect();
    if chars.len() < 5 {
        return None;
    }
    let pattern = chars.iter().enumerate().all(|(i, c)| {
        if i % 2 == 0 {
            c.is_alphanumeric()
        } else {
            is_separator(*c)
        }
    });
    pattern.then(|| chars.iter().step_by(2).collect())
}

/// `t e l e g r a m` -> `telegram`. Runs of at least three single-character tokens are joined;
/// a double space (an empty token) ends a run, so `g i t  c l o n e` becomes `git clone`.
fn join_spaced_letters(s: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut run: Vec<&str> = Vec::new();
    let flush = |run: &mut Vec<&str>, out: &mut Vec<String>| {
        if run.len() >= 3 {
            out.push(run.concat());
        } else {
            out.extend(run.iter().map(|t| t.to_string()));
        }
        run.clear();
    };
    for token in s.split(' ') {
        if token.chars().count() == 1 && token.chars().all(char::is_alphanumeric) {
            run.push(token);
        } else {
            flush(&mut run, &mut out);
            out.push(undot(token).unwrap_or_else(|| token.to_string()));
        }
    }
    flush(&mut run, &mut out);
    out.join(" ")
}

/// Lowercases and removes the common keyword-hiding tricks. Hangul and other scripts pass through.
pub fn fold(input: &str) -> String {
    let mapped: String = input
        .chars()
        .filter(|c| !is_invisible(*c))
        .flat_map(|c| {
            let c = match c {
                '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c), // full-width ASCII
                '\u{3000}' => ' ',
                c if c.is_whitespace() => ' ',
                c => c,
            };
            c.to_lowercase().collect::<Vec<_>>()
        })
        .map(latin_lookalike)
        .collect();
    join_spaced_letters(&mapped)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Substring search with word boundaries on ASCII-alphanumeric edges of `term`.
/// `install` does not match `installation`; `.zip` matches `project.zip`; Hangul terms match
/// anywhere (Korean attaches particles directly to words, so a boundary would be wrong).
pub fn contains_term(hay: &str, term: &str) -> bool {
    let strict_left = term
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    let strict_right = term
        .chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    hay.match_indices(term).any(|(i, m)| {
        let before_ok = !strict_left
            || !hay[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let after_ok = !strict_right
            || !hay[i + m.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        before_ok && after_ok
    })
}

pub fn contains_any(hay: &str, terms: &[&str]) -> bool {
    terms.iter().any(|t| contains_term(hay, t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_the_usual_disguises() {
        assert_eq!(fold("Tele\u{200b}gram"), "telegram");
        assert_eq!(fold("ｔｅｌｅｇｒａｍ"), "telegram");
        assert_eq!(fold("t\u{0435}legram"), "telegram"); // Cyrillic е
        assert_eq!(fold("t e l e g r a m"), "telegram");
        assert_eq!(fold("t.e.l.e.g.r.a.m"), "telegram");
        assert_eq!(fold("g i t  c l o n e"), "git clone");
        assert_eq!(fold("텔 레 그 램"), "텔레그램");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        assert_eq!(
            fold("Meet me at 5 PM, see the e.g. list"),
            "meet me at 5 pm, see the e.g. list"
        );
        assert_eq!(fold("I am a    dev"), "i am a dev");
        assert_eq!(
            fold("프로필을 보고 연락드렸어요"),
            "프로필을 보고 연락드렸어요"
        );
    }

    #[test]
    fn word_boundaries_for_ascii_terms() {
        assert!(contains_term("please install it", "install"));
        assert!(!contains_term("the installation is on friday", "install"));
        assert!(!contains_term("reinstall", "install"));
        assert!(contains_term("unzip project.zip now", ".zip"));
        assert!(!contains_term("a file.zipper", ".zip"));
        assert!(contains_term("https://t.me/abc", "t.me/"));
        assert!(!contains_term("budget.me/x", "t.me/"));
        // Hangul has no boundary requirement: particles attach directly.
        assert!(contains_term("다운로드해서 확인", "다운로드"));
        assert!(contains_term("git clone해서", "git clone"));
    }
}
