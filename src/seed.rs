//! Recovery phrases pasted into a message: twelve or more words of the
//! BIP-39 English list in a row. Words are never echoed: a finding says how
//! many words there are, never which.

use crate::hash::sha256;

static WORDLIST: &str = include_str!("../data/bip39-english.txt");

fn index(word: &str) -> Option<usize> {
    words().binary_search(&word).ok()
}

fn words() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| WORDLIST.split_whitespace().collect())
}

/// A run of list words: byte range in the text, and how many words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Run {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) words: usize,
    /// A run of 12, 15, 18, 21 or 24 words whose BIP-39 checksum holds.
    pub(crate) checksum: bool,
}

/// Does this phrase of list words carry a valid BIP-39 checksum?
fn checksum(indices: &[usize]) -> bool {
    let n = indices.len();
    if !matches!(n, 12 | 15 | 18 | 21 | 24) {
        return false;
    }
    let total_bits = n * 11;
    let check_bits = total_bits / 33;
    let entropy_bits = total_bits - check_bits;
    let mut bits: Vec<bool> = Vec::with_capacity(total_bits);
    for &i in indices {
        for b in (0..11).rev() {
            bits.push((i >> b) & 1 == 1);
        }
    }
    let entropy: Vec<u8> = bits[..entropy_bits]
        .chunks(8)
        .map(|c| c.iter().fold(0u8, |acc, &b| (acc << 1) | u8::from(b)))
        .collect();
    let hash = sha256(&entropy);
    (0..check_bits).all(|k| ((hash[k / 8] >> (7 - k % 8)) & 1 == 1) == bits[entropy_bits + k])
}

/// Runs of twelve or more list words in `text` (lower case expected).
/// Words may be separated by spaces, commas, new lines or numbering
/// ("1. abandon 2. ability").
pub(crate) fn runs(text: &str) -> Vec<Run> {
    let mut out = Vec::new();
    // (start, end, index in the list or None)
    let mut current: Vec<(usize, usize, usize)> = Vec::new();
    let flush = |current: &mut Vec<(usize, usize, usize)>, out: &mut Vec<Run>| {
        if current.len() >= 12 {
            let indices: Vec<usize> = current.iter().map(|w| w.2).collect();
            // The phrase may sit inside a longer run: try every standard
            // length at every start, longest first.
            let mut valid = None;
            'search: for n in [24, 21, 18, 15, 12] {
                if n > indices.len() {
                    continue;
                }
                for s in 0..=indices.len() - n {
                    if checksum(&indices[s..s + n]) {
                        valid = Some((s, n));
                        break 'search;
                    }
                }
            }
            let run = match valid {
                Some((s, n)) => Run {
                    start: current[s].0,
                    end: current[s + n - 1].1,
                    words: n,
                    checksum: true,
                },
                None => Run {
                    start: current[0].0,
                    end: current[current.len() - 1].1,
                    words: current.len(),
                    checksum: false,
                },
            };
            out.push(run);
        }
        current.clear();
    };
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_lowercase() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let glued = i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] >= 0x80);
            let glued_before = start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] >= 0x80);
            match index(&text[start..i]).filter(|_| !glued && !glued_before) {
                Some(found) => current.push((start, i, found)),
                None => flush(&mut current, &mut out),
            }
        } else if bytes[i].is_ascii_whitespace() || matches!(bytes[i], b',' | b';' | b'-') {
            i += 1;
        } else if bytes[i].is_ascii_digit() {
            // Numbering: "1." "12)" "3:" between words.
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start > 2 || !(i < bytes.len() && matches!(bytes[i], b'.' | b')' | b':' | b' ')) {
                flush(&mut current, &mut out);
            } else if bytes[i] != b' ' {
                i += 1;
            }
        } else {
            flush(&mut current, &mut out);
            i += 1;
        }
    }
    flush(&mut current, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list() {
        assert_eq!(words().len(), 2048);
        assert_eq!(index("abandon"), Some(0));
        assert_eq!(index("zoo"), Some(2047));
        assert_eq!(index("bitcoin"), None);
    }

    #[test]
    fn checksums() {
        // BIP-39 test vectors.
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let run = runs(phrase);
        assert_eq!(run.len(), 1);
        assert!(run[0].checksum && run[0].words == 12);
        let wrong = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert!(!runs(wrong)[0].checksum);
        let long = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth \
                    useful legal winner thank year wave sausage worth title";
        assert!(runs(long)[0].checksum && runs(long)[0].words == 24);
        let numbered = "1. abandon 2. abandon 3. abandon 4. abandon 5. abandon 6. abandon 7. abandon 8. abandon \
                        9. abandon 10. abandon 11. abandon 12. about";
        assert!(runs(numbered)[0].checksum);
        assert!(runs("tent rope lantern blanket knife").is_empty());
    }
}
