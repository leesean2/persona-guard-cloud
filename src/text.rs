//! Text fingerprints for template-reuse detection.
//!
//! A scam script is usually sent from many accounts with only a name, company or number swapped.
//! A simhash over word trigrams stays close (small Hamming distance) under such edits and far
//! apart for unrelated text. Only the 64-bit hash is persisted next to a message.

/// Messages shorter than this are too short to fingerprint reliably ("hi, are you there?").
pub const MIN_WORDS: usize = 12;

/// Default Hamming-distance threshold for "same template" (out of 64 bits).
pub const DEFAULT_MAX_DISTANCE: u32 = 8;

/// splitmix64 finaliser — FNV alone diffuses poorly into the high bits for short inputs.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    mix(h)
}

/// Lower-cased words with punctuation stripped; urls collapse to `<url>` and numbers to `#`, so
/// per-target details do not break the match.
pub fn normalize(text: &str) -> Vec<String> {
    text.split_whitespace()
        .filter_map(|tok| {
            let lower = tok.to_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                return Some("<url>".to_string());
            }
            let word: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
            if word.is_empty() {
                None
            } else if word.chars().all(char::is_numeric) {
                Some("#".to_string())
            } else {
                Some(word)
            }
        })
        .collect()
}

/// Simhash of the text, or `None` when it is too short to compare meaningfully.
/// Returned as `i64` because that is what Postgres `BIGINT` stores (bit pattern is preserved).
pub fn simhash(text: &str) -> Option<i64> {
    let words = normalize(text);
    if words.len() < MIN_WORDS {
        return None;
    }
    let mut votes = [0i32; 64];
    // Bigrams: one swapped word perturbs 2 shingles instead of 3, so templates survive edits.
    for w in words.windows(2) {
        let h = hash64(&w.join(" "));
        for (bit, v) in votes.iter_mut().enumerate() {
            *v += if (h >> bit) & 1 == 1 { 1 } else { -1 };
        }
    }
    let bits = votes
        .iter()
        .enumerate()
        .filter(|(_, v)| **v > 0)
        .fold(0u64, |acc, (bit, _)| acc | (1 << bit));
    Some(bits as i64)
}

pub fn hamming(a: i64, b: i64) -> u32 {
    (a ^ b).count_ones()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str = "Hi {NAME}, I came across your GitHub profile and was really impressed by your \
        blockchain work. We are hiring senior engineers at {CO} with a salary of {N} per year. \
        Before the interview please clone the repository below, run it locally and send me a screenshot.";

    fn fill(name: &str, co: &str, n: &str) -> String {
        SCRIPT
            .replace("{NAME}", name)
            .replace("{CO}", co)
            .replace("{N}", n)
    }

    #[test]
    fn swapped_details_stay_close() {
        let a = simhash(&fill("Minho", "Acme Labs", "120000")).unwrap();
        let b = simhash(&fill("Sarah", "Globex Corp", "95000")).unwrap();
        assert!(
            hamming(a, b) <= DEFAULT_MAX_DISTANCE,
            "distance {}",
            hamming(a, b)
        );

        // A heavier rewrite (new opener + extra sentence) measured 14: missed at the default
        // threshold on purpose (precision first), caught by raising `max_distance`, and still far
        // below the ~30 seen for unrelated text.
        let c = simhash(&format!(
            "Hello! {} Looking forward to hearing from you.",
            fill("Jo", "Initech", "80000")
        ))
        .unwrap();
        let d = hamming(a, c);
        assert!(d > DEFAULT_MAX_DISTANCE && d <= 20, "distance {d}");
    }

    #[test]
    fn unrelated_text_is_far() {
        let a = simhash(&fill("Minho", "Acme Labs", "120000")).unwrap();
        let other = "Thanks for the update on the quarterly planning meeting. I have moved the review \
            to Thursday afternoon so that the design team can join, and I will share the agenda and \
            the latest budget numbers before we start.";
        let b = simhash(other).unwrap();
        assert!(
            hamming(a, b) > DEFAULT_MAX_DISTANCE + 8,
            "distance {}",
            hamming(a, b)
        );
    }

    #[test]
    fn short_text_has_no_fingerprint_and_urls_are_collapsed() {
        assert!(simhash("hi are you there").is_none());
        assert_eq!(
            normalize("see https://a.test/x?id=1 now 42"),
            vec!["see", "<url>", "now", "#"]
        );
    }
}
