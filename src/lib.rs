//! Find payment details in messages and profiles: crypto addresses checked
//! by their checksums, pasted recovery phrases, payment handles and links,
//! gift-card requests, IBANs, card numbers and requests for bank details.
//!
//! ```
//! use targa_payments::{find, Confidence};
//!
//! let text = "deposit 50 usdt to TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW then send the screenshot";
//! let found = find(text);
//! assert_eq!(found[0].label, "payment_tron");
//! assert_eq!(found[0].value, "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW");
//! assert_eq!(found[0].confidence, Confidence::High);
//! assert!(found[0].has_reason("base58check"));
//!
//! // A hash, a commit or a broken address is not a payment detail.
//! assert!(find("tx 0xb067e82ff9225c45509ea70fc81499237155ba41639c368a47b092217dc0149b failed").is_empty());
//! ```
//!
//! Findings have `kind: Kind::Contact`, as contacts do: like a phone
//! number, a wallet or a payment handle is a way to take a deal off the
//! platform. Labels start with `payment_`. Card numbers are masked in
//! `value`, and a recovery phrase is never echoed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bank;
mod crypto;
mod data;
mod hash;
mod json;
mod seed;

use std::sync::OnceLock;

pub use targa_finding::{self, Confidence, Finding, Kind, Reason, Span};

use data::{Data, Take};
use targa_unmask::{unmask, unmask_mapped, Unmasked};

/// The longest text read, in bytes; the rest is not checked.
pub const MAX_TEXT: usize = 32 * 1024;

/// The examples in the README, run as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

/// What to report.
///
/// ```
/// use targa_payments::{find_with, Confidence, Options};
///
/// let options = Options::new().min_confidence(Confidence::High).labels(["payment_iban"]);
/// let found = find_with("IBAN DE89 3704 0044 0532 0130 00, or paypal.me/lena_demo", &options);
/// assert_eq!(found.len(), 1);
/// assert_eq!(found[0].value, "DE89370400440532013000");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Leave out findings below this confidence. `Low` by default.
    pub min_confidence: Confidence,
    /// Report only these labels; empty (the default) reports all.
    pub labels: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options::new()
    }
}

impl Options {
    /// Every label, every confidence.
    ///
    /// ```
    /// assert!(targa_payments::Options::new().labels.is_empty());
    /// ```
    pub fn new() -> Self {
        Options {
            min_confidence: Confidence::Low,
            labels: Vec::new(),
        }
    }

    /// Sets the lowest confidence reported.
    ///
    /// ```
    /// use targa_payments::{Confidence, Options};
    /// assert_eq!(Options::new().min_confidence(Confidence::High).min_confidence, Confidence::High);
    /// ```
    #[must_use]
    pub fn min_confidence(mut self, lowest: Confidence) -> Self {
        self.min_confidence = lowest;
        self
    }

    /// Reports only these labels.
    ///
    /// ```
    /// let options = targa_payments::Options::new().labels(["payment_btc", "payment_evm"]);
    /// assert_eq!(options.labels, ["payment_btc", "payment_evm"]);
    /// ```
    #[must_use]
    pub fn labels<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.labels = labels.into_iter().map(Into::into).collect();
        self
    }
}

/// Every label a finding can carry.
///
/// ```
/// assert!(targa_payments::labels().contains(&"payment_seed_phrase"));
/// assert_eq!(targa_payments::labels().len(), 25);
/// ```
pub fn labels() -> &'static [&'static str] {
    &data::LABELS
}

/// The reason codes, each with the sentence a finding carries.
const REASONS: &[(&str, &str)] = &[
    ("base58check", "A base58check address whose checksum holds."),
    ("bech32_checksum", "A SegWit address whose bech32 checksum holds."),
    (
        "bech32m_checksum",
        "A Taproot or later SegWit address whose bech32m checksum holds.",
    ),
    (
        "eip55_checksum",
        "An EVM address whose mixed-case EIP-55 checksum holds.",
    ),
    (
        "evm_hex",
        "0x and 40 hexadecimal digits in one case: an EVM address, which carries no checksum in this form.",
    ),
    ("ton_crc16", "A TON address whose CRC-16 checksum holds."),
    (
        "ton_raw",
        "A TON address in raw form: a workchain and 64 hexadecimal digits.",
    ),
    (
        "solana_key",
        "A base58 string that decodes to a 32-byte key, as Solana addresses do. It carries no checksum.",
    ),
    ("chain_named", "The chain or wallet is named next to it."),
    (
        "bip39_checksum",
        "Words of the BIP-39 list whose checksum holds: a recovery phrase that would open a wallet.",
    ),
    (
        "bip39_words",
        "Twelve or more words of the BIP-39 list next to words about a wallet or a phrase.",
    ),
    (
        "seed_request",
        "Asks to type, send or confirm a recovery phrase or private key.",
    ),
    ("payment_link", "A link of the payment app's own form."),
    ("app_named", "The payment app is named next to it."),
    ("upi_handle", "A UPI payment address: a name and a known UPI handle."),
    (
        "pix_key",
        "A Pix key next to the word Pix or chave: a CPF, a CNPJ, a phone number, an email or a random key.",
    ),
    ("valid_cpf", "The key is a CPF whose check digits hold."),
    ("valid_cnpj", "The key is a CNPJ whose check digits hold."),
    ("gift_card_request", "Names a gift-card brand and asks for its codes."),
    (
        "iban_checksum",
        "An IBAN of the right length for its country whose mod-97 check holds.",
    ),
    (
        "luhn_valid",
        "A card number of a known network and length whose Luhn check digit holds.",
    ),
    ("card_named", "A word about cards stands next to the number."),
    (
        "bank_detail_request",
        "Asks for bank or card details: an account number, a routing code, a card number.",
    ),
    (
        "routing_checksum",
        "A US routing number whose ABA checksum holds stands next to the request.",
    ),
    (
        "secret_requested",
        "Asks for a secret that pays out: a CVV, a PIN, an online banking login, a one-time code.",
    ),
    (
        "disguised",
        "Written to get past a filter: spaced, split, full-width or with invisible characters.",
    ),
];

fn detail(code: &str) -> &'static str {
    REASONS.iter().find(|(c, _)| *c == code).map_or("", |(_, d)| d)
}

/// The reason codes a finding can carry, each with its sentence.
///
/// ```
/// assert!(targa_payments::reasons().iter().any(|(code, _)| *code == "luhn_valid"));
/// ```
pub fn reasons() -> &'static [(&'static str, &'static str)] {
    REASONS
}

fn unmask_options() -> targa_unmask::Options {
    targa_unmask::Options::new().lower(false)
}

/// Lower case that keeps every byte offset: a character whose lower case
/// has another length stays as it is.
fn lower_same_len(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let mut lower = c.to_lowercase();
        match (lower.next(), lower.next()) {
            (Some(l), None) if l.len_utf8() == c.len_utf8() => out.push(l),
            _ => out.push(c),
        }
    }
    out
}

fn normalize(word: &str) -> String {
    lower_same_len(&unmask(word, &unmask_options()))
}

fn rules() -> &'static Data {
    static DATA: OnceLock<Data> = OnceLock::new();
    DATA.get_or_init(|| {
        Data::load(include_str!("../data/payments.json"), &normalize).expect("the build script checked the data file")
    })
}

fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn floor(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn ceil(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() && !is_han(c)
}

fn is_han(c: char) -> bool {
    matches!(c as u32, 0x3400..=0x4dbf | 0x4e00..=0x9fff | 0xf900..=0xfaff | 0x20000..=0x2ffff)
}

/// Where `word` stands in `low` as a whole word (substring for Chinese).
fn occurrences(low: &str, word: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let first = word.chars().next().unwrap_or(' ');
    let last = word.chars().next_back().unwrap_or(' ');
    for (at, _) in low.match_indices(word) {
        let end = at + word.len();
        let before = low[..at].chars().next_back();
        let after = low[end..].chars().next();
        let left_ok = !is_word_char(first) || !before.is_some_and(is_word_char);
        let right_ok = !is_word_char(last) || !after.is_some_and(is_word_char);
        if left_ok && right_ok {
            out.push((at, end));
        }
    }
    out
}

fn all_occurrences(low: &str, words: &[String]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = words.iter().flat_map(|w| occurrences(low, w)).collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn near(spans: &[(usize, usize)], from: usize, to: usize) -> bool {
    spans.iter().any(|&(s, e)| e > from && s < to)
}

/// The start of the sentence that holds `at` (looking back at most 400
/// bytes).
fn sentence_start(low: &str, at: usize) -> usize {
    let at = floor(low, at);
    let limit = floor(low, at.saturating_sub(400));
    let mut next_is_space = true;
    for (i, c) in low[limit..at].char_indices().rev() {
        let i = limit + i;
        let ends = matches!(c, '\n' | '!' | '?' | '。' | '！' | '？') || (c == '.' && next_is_space);
        if ends {
            return i + c.len_utf8();
        }
        next_is_space = c.is_whitespace();
    }
    limit
}

/// One finding before it becomes a [`Finding`]: byte range in the unmasked
/// text.
#[derive(Debug, Clone)]
struct Hit {
    label: &'static str,
    value: String,
    start: usize,
    end: usize,
    confidence: Confidence,
    reasons: Vec<&'static str>,
}

fn label_of(label: &str) -> &'static str {
    data::LABELS
        .iter()
        .copied()
        .find(|l| *l == label)
        .unwrap_or("payment_bank_account")
}

/// The text being read: unmasked, and a lower-case copy with the same byte
/// offsets.
struct Reading {
    unmasked: Unmasked,
    low: String,
}

impl Reading {
    fn text(&self) -> &str {
        &self.unmasked.text
    }
}

// ---------------------------------------------------------------------------
// Addresses, IBANs and card numbers: runs of letters and digits, joined
// across single spaces and dashes when the parts only make sense together.

#[derive(Debug, Clone, Copy)]
struct Chunk {
    start: usize,
    end: usize,
}

fn chunks(text: &str) -> Vec<Chunk> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            // TON's raw form keeps its colon: "0:" or "-1:".
            if i < bytes.len() && bytes[i] == b':' && (&text[start..i] == "0" || &text[start..i] == "1") {
                let tail = i + 1;
                let mut j = tail;
                while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j - tail == 64 {
                    let start = if start > 0 && bytes[start - 1] == b'-' {
                        start - 1
                    } else {
                        start
                    };
                    out.push(Chunk { start, end: j });
                    i = j;
                    continue;
                }
            }
            out.push(Chunk { start, end: i });
        } else {
            i += 1;
        }
    }
    out
}

/// The separator between two chunks, if they may be joined: nothing, one
/// space or one dash.
fn joinable(text: &str, a: Chunk, b: Chunk) -> Option<&str> {
    let gap = &text[a.end..b.start];
    matches!(gap, "" | " " | "-").then_some(gap)
}

/// Do these chunks look like one value cut into pieces? Digits may come in
/// groups of any size (card numbers are printed 4-4-4-4, 4-6-5 or 8-8);
/// anything else must be cut evenly (groups of one size and a shorter
/// last one) or in two near halves, as no sentence is.
fn pieces(text: &str, parts: &[Chunk]) -> bool {
    if parts
        .iter()
        .all(|c| text[c.start..c.end].bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    // A dash may belong to the value (TON addresses hold dashes): pieces
    // are what spaces cut.
    let mut lens: Vec<usize> = vec![parts[0].end - parts[0].start];
    for pair in parts.windows(2) {
        let gap = &text[pair[0].end..pair[1].start];
        let len = gap.len() + pair[1].end - pair[1].start;
        if gap == " " {
            lens.push(len - 1);
        } else if let Some(last) = lens.last_mut() {
            *last += len;
        }
    }
    if lens.len() == 1 {
        return true;
    }
    let (last, rest) = lens.split_last().expect("at least two parts");
    let even = rest.iter().all(|&l| l == rest[0]) && *last <= rest[0];
    let halves = lens.len() == 2 && lens[0].abs_diff(lens[1]) <= 1;
    // A value that starts with a prefix ("0x", "bc1q") is often cut after it.
    even || halves
}

/// A hit without its position: label, value, confidence, reasons.
type Recognised = (&'static str, String, Confidence, Vec<&'static str>);

/// Is this a card number, an IBAN or an address? Returns the hit without
/// its position.
fn recognise(candidate: &str, joined: bool, data: &Data) -> Option<Recognised> {
    if candidate.bytes().all(|b| b.is_ascii_digit()) {
        if (14..=19).contains(&candidate.len()) && bank::luhn(candidate) && bank::network(candidate).is_some() {
            let masked = format!("**** {}", &candidate[candidate.len() - 4..]);
            return Some(("payment_card", masked, Confidence::Medium, vec!["luhn_valid"]));
        }
        return None;
    }
    let upper = candidate.to_ascii_uppercase();
    let iban_shaped =
        upper.len() >= 15 && upper.as_bytes()[0].is_ascii_alphabetic() && upper.as_bytes()[2].is_ascii_digit();
    if iban_shaped && bank::iban(&upper, |c| data.iban_lengths.get(c).copied()) {
        return Some(("payment_iban", upper, Confidence::High, vec!["iban_checksum"]));
    }
    let address = crypto::recognise(candidate)?;
    if joined && address.label == "payment_sol" {
        // Joined pieces with no checksum to prove them: only a key with
        // digits in it.
        if !candidate.bytes().any(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let confidence = if address.checked {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some((address.label, address.value, confidence, vec![address.reason]))
}

fn scan_chunks(reading: &Reading, data: &Data, hits: &mut Vec<Hit>) {
    let text = reading.text();
    let list = chunks(text);
    let mut i = 0;
    while i < list.len() {
        let mut best: Option<(usize, Recognised)> = None;
        let mut plain = String::new();
        let mut dashed = String::new();
        let mut has_dash = false;
        for j in i..list.len().min(i + 14) {
            if j > i {
                let Some(gap) = joinable(text, list[j - 1], list[j]) else {
                    break;
                };
                if gap == "-" {
                    dashed.push('-');
                    has_dash = true;
                }
            }
            let piece = &text[list[j].start..list[j].end];
            plain.push_str(piece);
            dashed.push_str(piece);
            if plain.len() > 100 {
                break;
            }
            if plain.len() < 12 {
                continue;
            }
            let joined = j > i;
            if joined && !pieces(text, &list[i..=j]) {
                continue;
            }
            let found = recognise(&plain, joined, data).or_else(|| {
                if has_dash {
                    recognise(&dashed, joined, data)
                } else {
                    None
                }
            });
            if let Some(found) = found {
                best = Some((j, found));
            }
        }
        match best {
            Some((j, (label, value, mut confidence, mut reasons))) => {
                let (start, end) = (list[i].start, list[j].end);
                // A word about cards or the chain next to it lifts it.
                let low = &reading.low;
                let from = floor(low, start.saturating_sub(60));
                let to = ceil(low, end + 60);
                let context = match label {
                    "payment_card" => Some((&data.card_context, "card_named")),
                    "payment_sol" => Some((&data.solana_context, "chain_named")),
                    _ => None,
                };
                if let Some((words, reason)) = context {
                    if near(&all_occurrences(&low[from..to], words), 0, to - from) {
                        confidence = Confidence::High;
                        reasons.push(reason);
                    }
                }
                // Cards and IBANs are printed in groups; an address is not.
                if j > i && !matches!(label, "payment_card" | "payment_iban") {
                    reasons.push("disguised");
                }
                hits.push(Hit {
                    label,
                    value,
                    start,
                    end,
                    confidence,
                    reasons,
                });
                i = j + 1;
            }
            None => i += 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Payment apps: links, and handles named next to the app.

fn email_at(text: &str, at_sign: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let local = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-');
    let mut s = at_sign;
    while s > 0 && local(bytes[s - 1]) {
        s -= 1;
    }
    let mut e = at_sign + 1;
    while e < bytes.len() && (bytes[e].is_ascii_alphanumeric() || bytes[e] == b'-' || bytes[e] == b'.') {
        e += 1;
    }
    while e > at_sign + 1 && bytes[e - 1] == b'.' {
        e -= 1;
    }
    let domain = &text[at_sign + 1..e];
    let tld = domain.rsplit('.').next().unwrap_or("");
    (s < at_sign && domain.contains('.') && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        .then_some((s, e))
}

/// Runs of digits with separators in `text[from..to]`: (start, end, digits).
fn digit_runs(text: &str, from: usize, to: usize, separators: &[u8]) -> Vec<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = from;
    while i < to {
        if bytes[i].is_ascii_digit() || (bytes[i] == b'+' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let start = i;
            let mut digits = String::new();
            let mut end = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'+' || separators.contains(&bytes[i])) {
                if bytes[i].is_ascii_digit() {
                    digits.push(bytes[i] as char);
                    end = i + 1;
                } else if bytes[i] == b'+' && i != start {
                    break;
                }
                i += 1;
                if digits.len() > 20 {
                    break;
                }
            }
            // Glued to letters: a code, not a number.
            let glued = bytes.get(end).is_some_and(u8::is_ascii_alphabetic)
                || (start > 0 && bytes[start - 1].is_ascii_alphabetic());
            if !glued {
                out.push((start, end, digits));
            }
            i = i.max(end);
        } else {
            i += 1;
        }
    }
    out
}

fn handle_after(text: &str, from: usize, to: usize, sigil: u8) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < to {
        if bytes[i] == sigil && !(i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            let start = i + 1;
            let mut e = start;
            let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
            while e < bytes.len() && ok(bytes[e]) {
                e += 1;
            }
            while e > start && matches!(bytes[e - 1], b'.' | b'-') {
                e -= 1;
            }
            let handle = &text[start..e];
            let letter_first = handle.bytes().next().is_some_and(|b| b.is_ascii_alphabetic());
            let is_email = bytes.get(e) == Some(&b'@');
            if (2..=32).contains(&handle.len()) && (sigil == b'@' || letter_first) && !is_email {
                return Some((i, e));
            }
        }
        i += 1;
    }
    None
}

const WECHAT_STOP: &[&str] = &[
    "wechat", "weixin", "pay", "payment", "transfer", "number", "account", "please", "thanks",
];

fn wechat_id_after(text: &str, from: usize, to: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < to {
        if bytes[i].is_ascii_alphabetic() && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let s = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-')) {
                i += 1;
            }
            let id = &text[s..i];
            let lower = id.to_ascii_lowercase();
            // IDs people share hold a digit, "_" or "-"; plain words do not.
            let marked = id.bytes().any(|b| b.is_ascii_digit() || b == b'_' || b == b'-');
            if (6..=20).contains(&id.len())
                && marked
                && !WECHAT_STOP.contains(&lower.as_str())
                && bytes.get(i) != Some(&b'@')
            {
                return Some((s, i));
            }
        } else {
            i += 1;
        }
    }
    None
}

fn pix_key(digits: &str) -> Option<&'static str> {
    match digits.len() {
        11 if bank::cpf(digits) => Some("valid_cpf"),
        // A phone number: area code, then a mobile number starting with 9.
        11 if digits.as_bytes()[2] == b'9' && digits.as_bytes()[0] != b'0' => Some("pix_key"),
        13 if digits.starts_with("55") && digits.as_bytes()[4] == b'9' => Some("pix_key"),
        14 if bank::cnpj(digits) => Some("valid_cnpj"),
        _ => None,
    }
}

fn uuid_at(text: &str, from: usize, to: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i + 36 <= bytes.len() && i < to {
        let cand = &bytes[i..i + 36];
        let shape = cand.iter().enumerate().all(|(k, &b)| {
            if matches!(k, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
        let bounded = (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes.get(i + 36).map_or(true, |b| !b.is_ascii_alphanumeric());
        if shape && bounded {
            return Some((i, i + 36));
        }
        i += 1;
    }
    None
}

/// The handle an app takes, in `text[from..to]`: (start, end, value, reason).
fn take_handle(text: &str, from: usize, to: usize, take: Take) -> Option<(usize, usize, String, &'static str)> {
    match take {
        Take::Email => {
            let at = text[from..to].find('@')? + from;
            let (s, e) = email_at(text, at)?;
            Some((s, e, text[s..e].to_ascii_lowercase(), "app_named"))
        }
        Take::UsPhone | Take::CnPhone | Take::RuPhone => {
            for (s, e, digits) in digit_runs(text, from, to, b" -().") {
                let value = match take {
                    Take::UsPhone => match digits.len() {
                        10 => Some(digits.clone()),
                        11 if digits.starts_with('1') => Some(digits[1..].to_string()),
                        _ => None,
                    },
                    Take::CnPhone => match digits.len() {
                        11 if digits.starts_with('1') => Some(digits.clone()),
                        13 if digits.starts_with("861") => Some(digits[2..].to_string()),
                        _ => None,
                    },
                    _ => match digits.len() {
                        11 if digits.starts_with('7') || digits.starts_with('8') => Some(format!("7{}", &digits[1..])),
                        10 if digits.starts_with('9') => Some(format!("7{digits}")),
                        _ => None,
                    },
                };
                if let Some(value) = value {
                    return Some((s, e, value, "app_named"));
                }
            }
            None
        }
        Take::AtHandle | Take::Cashtag => {
            let sigil = if take == Take::AtHandle { b'@' } else { b'$' };
            let (s, e) = handle_after(text, from, to, sigil)?;
            Some((s, e, text[s + 1..e].to_ascii_lowercase(), "app_named"))
        }
        Take::WechatId => {
            let (s, e) = wechat_id_after(text, from, to)?;
            Some((s, e, text[s..e].to_string(), "app_named"))
        }
        Take::PixKey => {
            if let Some((s, e)) = uuid_at(text, from, to) {
                return Some((s, e, text[s..e].to_ascii_lowercase(), "pix_key"));
            }
            for (s, e, digits) in digit_runs(text, from, to, b" -()./") {
                if let Some(reason) = pix_key(&digits) {
                    return Some((s, e, digits, reason));
                }
            }
            None
        }
        Take::YoomoneyWallet => {
            for (s, e, digits) in digit_runs(text, from, to, b" -") {
                if digits.starts_with("4100") && (14..=16).contains(&digits.len()) {
                    return Some((s, e, digits, "app_named"));
                }
            }
            None
        }
        // Found without a name: UPI addresses by their handle, links by
        // their prefix.
        Take::Vpa | Take::Link => None,
    }
}

fn scan_apps(reading: &Reading, data: &Data, hits: &mut Vec<Hit>) {
    let text = reading.text();
    let low = &reading.low;
    // (hit, distance from the app's name)
    let mut found: Vec<(Hit, usize)> = Vec::new();
    let wechat_payments = all_occurrences(low, &data.wechat_payment_words);
    for app in &data.apps {
        let label = label_of(&app.label);
        // Links: the id after the app's own prefix.
        for prefix in &app.links {
            for (at, _) in low.match_indices(prefix.as_str()) {
                // "evilpaypal.me/" is not PayPal's link.
                let glued =
                    at > 0 && (low.as_bytes()[at - 1].is_ascii_alphanumeric() || low.as_bytes()[at - 1] == b'.');
                if glued && !low[..at].ends_with("www.") {
                    continue;
                }
                let s = at + prefix.len();
                let bytes = text.as_bytes();
                let mut e = s;
                while e < bytes.len()
                    && (bytes[e].is_ascii_alphanumeric() || matches!(bytes[e], b'_' | b'-' | b'.' | b'@' | b'$'))
                {
                    e += 1;
                }
                while e > s && matches!(bytes[e - 1], b'.' | b'-') {
                    e -= 1;
                }
                if e - s < 2 {
                    continue;
                }
                let id = text[s..e].trim_start_matches('$').to_ascii_lowercase();
                if !id.bytes().any(|b| b.is_ascii_alphanumeric()) {
                    continue;
                }
                found.push((
                    Hit {
                        label,
                        value: id,
                        start: at,
                        end: e,
                        confidence: Confidence::High,
                        reasons: vec!["payment_link"],
                    },
                    0,
                ));
            }
        }
        // Handles named next to the app.
        let generic_wechat = label == "payment_wechat_pay";
        for name in &app.names {
            let pay_name = matches!(
                name.as_str(),
                "wechat pay" | "wechatpay" | "weixin pay" | "微信支付" | "微信转账" | "微信收款" | "微信付款"
            );
            for (s, e) in occurrences(low, name) {
                // "WeChat" alone is a messenger: it is a way to pay only
                // with a word about paying next to it.
                if generic_wechat && !pay_name && !near(&wechat_payments, s.saturating_sub(40), e + 60) {
                    continue;
                }
                let reach = if generic_wechat { 30 } else { 60 };
                let to = ceil(text, e + reach);
                for &take in &app.takes {
                    if let Some((hs, he, value, reason)) = take_handle(text, e, to, take) {
                        found.push((
                            Hit {
                                label,
                                value,
                                start: hs,
                                end: he,
                                confidence: Confidence::High,
                                reasons: vec![reason, "app_named"],
                            },
                            hs - e,
                        ));
                    }
                }
                let _ = s;
            }
        }
    }
    // UPI addresses: a name and a known handle, no app name needed.
    for (at, _) in text.match_indices('@') {
        let bytes = text.as_bytes();
        let mut s = at;
        while s > 0 && (bytes[s - 1].is_ascii_alphanumeric() || matches!(bytes[s - 1], b'.' | b'_' | b'-')) {
            s -= 1;
        }
        let mut e = at + 1;
        while e < bytes.len() && bytes[e].is_ascii_alphabetic() {
            e += 1;
        }
        let handle = low[at + 1..e].to_string();
        let continues = bytes
            .get(e)
            .is_some_and(|b| *b == b'.' && bytes.get(e + 1).is_some_and(u8::is_ascii_alphanumeric))
            || bytes.get(e).is_some_and(u8::is_ascii_digit);
        if s + 2 <= at && !continues && data.upi_handles.contains(&handle) {
            found.push((
                Hit {
                    label: "payment_upi",
                    value: low[s..e].to_string(),
                    start: s,
                    end: e,
                    confidence: Confidence::High,
                    reasons: vec!["upi_handle"],
                },
                0,
            ));
        }
    }
    // Nearest name first; one finding per place.
    found.sort_by_key(|(h, distance)| (*distance, h.start));
    for (hit, _) in found {
        let mut hit = hit;
        hit.reasons.dedup();
        if !hits.iter().any(|h| h.start < hit.end && hit.start < h.end) {
            hits.push(hit);
        }
    }
}

// ---------------------------------------------------------------------------
// Requests: recovery phrases, gift cards, bank details.

fn negated(low: &str, at: usize, data: &Data) -> bool {
    let start = sentence_start(low, at);
    let negations = all_occurrences(&low[start..at], &data.negations);
    !negations.is_empty()
}

fn scan_seeds(reading: &Reading, data: &Data, hits: &mut Vec<Hit>) {
    let low = &reading.low;
    let strong = all_occurrences(low, &data.seed_words);
    let weak = all_occurrences(low, &data.seed_context);
    let mut any_run = false;
    for run in seed::runs(low) {
        let from = floor(low, run.start.saturating_sub(120));
        let to = ceil(low, run.end + 60);
        let named = near(&strong, from, to) || near(&weak, from, to);
        if run.checksum || named {
            any_run = true;
            let reasons = vec![if run.checksum { "bip39_checksum" } else { "bip39_words" }];
            // Twelve list words can pass the checksum by chance (one in
            // sixteen): with nothing about a wallet near them, they are
            // only a hint.
            let confidence = match (run.checksum, named || run.words >= 18) {
                (true, true) => Confidence::High,
                (true, false) => Confidence::Low,
                _ => Confidence::Medium,
            };
            hits.push(Hit {
                label: "payment_seed_phrase",
                value: String::new(),
                start: run.start,
                end: run.end,
                confidence,
                reasons,
            });
        }
    }
    if any_run {
        return;
    }
    let asks = all_occurrences(low, &data.seed_asks);
    for &(s, e) in &strong {
        let from = sentence_start(low, s);
        let to = ceil(low, e + 80);
        if near(&asks, from, to) && !negated(low, s, data) {
            hits.push(Hit {
                label: "payment_seed_phrase",
                value: String::new(),
                start: s,
                end: e,
                confidence: Confidence::Medium,
                reasons: vec!["seed_request"],
            });
            return;
        }
    }
}

fn scan_gift_cards(reading: &Reading, data: &Data, hits: &mut Vec<Hit>) {
    let low = &reading.low;
    let cards = all_occurrences(low, &data.card_words);
    let codes = all_occurrences(low, &data.code_words);
    let asks = all_occurrences(low, &data.gift_asks);
    let mut done: Vec<&str> = Vec::new();
    for (brand, aliases) in &data.brands {
        for alias in aliases {
            for (s, e) in occurrences(low, alias) {
                let card = near(&cards, s.saturating_sub(30), e + 30);
                let from = s.saturating_sub(160);
                let to = e + 160;
                if card
                    && near(&codes, from, to)
                    && near(&asks, from, to)
                    && !negated(low, s, data)
                    && !done.contains(&brand.as_str())
                {
                    done.push(brand);
                    hits.push(Hit {
                        label: "payment_gift_card",
                        value: brand.clone(),
                        start: s,
                        end: e,
                        confidence: Confidence::High,
                        reasons: vec!["gift_card_request"],
                    });
                }
            }
        }
    }
}

fn scan_bank(reading: &Reading, data: &Data, hits: &mut Vec<Hit>) {
    if hits.iter().any(|h| matches!(h.label, "payment_card" | "payment_iban")) {
        return;
    }
    let low = &reading.low;
    let details = all_occurrences(low, &data.bank_details);
    let asks = all_occurrences(low, &data.bank_asks);
    for &(s, e) in &details {
        let from = floor(low, s.saturating_sub(120));
        let to = ceil(low, e + 120);
        let distinct: Vec<&str> = {
            let mut words: Vec<&str> = details
                .iter()
                .filter(|&&(a, b)| b > from && a < to)
                .map(|&(a, b)| &low[a..b])
                .collect();
            words.sort_unstable();
            words.dedup();
            words
        };
        let asked = near(&asks, from, to);
        let routing = digit_runs(reading.text(), from, to, b"")
            .iter()
            .any(|(_, _, d)| bank::aba(d));
        if (distinct.len() >= 2 || asked || routing) && !negated(low, s, data) {
            let secret = distinct.iter().any(|w| data.bank_secrets.iter().any(|x| x == w));
            let mut reasons = vec!["bank_detail_request"];
            if secret {
                reasons.push("secret_requested");
            }
            if routing {
                reasons.push("routing_checksum");
            }
            let secret = secret || routing;
            hits.push(Hit {
                label: "payment_bank_account",
                value: String::new(),
                start: s,
                end: e,
                confidence: if secret || (asked && distinct.len() >= 2) {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
                reasons,
            });
            return;
        }
    }
}

fn run(text: &str, options: &Options) -> Vec<Finding> {
    let data = rules();
    let original = cut(text, MAX_TEXT);
    let unmasked = unmask_mapped(original, &unmask_options());
    let low = lower_same_len(&unmasked.text);
    let reading = Reading { unmasked, low };
    let mut hits: Vec<Hit> = Vec::new();
    scan_chunks(&reading, data, &mut hits);
    let mut others: Vec<Hit> = Vec::new();
    scan_apps(&reading, data, &mut others);
    scan_seeds(&reading, data, &mut others);
    scan_gift_cards(&reading, data, &mut others);
    for hit in others {
        if !hits.iter().any(|h| h.start < hit.end && hit.start < h.end) {
            hits.push(hit);
        }
    }
    scan_bank(&reading, data, &mut hits);
    hits.sort_by_key(|h| (h.start, h.end));
    // Never overlapping: the first one found at a place keeps it.
    let mut kept: Vec<Hit> = Vec::with_capacity(hits.len());
    for hit in hits {
        if kept.last().map_or(true, |k| k.end <= hit.start) {
            kept.push(hit);
        }
    }
    kept.into_iter()
        .filter(|h| h.confidence >= options.min_confidence)
        .filter(|h| options.labels.is_empty() || options.labels.iter().any(|l| l == h.label))
        .map(|h| {
            let span = reading.unmasked.original_span(h.start..h.end);
            let mut reasons = h.reasons.clone();
            let written = span.slice(original).unwrap_or("");
            let grouped = matches!(h.label, "payment_card" | "payment_iban")
                && written
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-');
            if !grouped && !reasons.contains(&"disguised") && written != &reading.text()[h.start..h.end] {
                reasons.push("disguised");
            }
            let mut finding = Finding::new(Kind::Contact, h.label, h.value)
                .at(span)
                .confidence(h.confidence);
            for code in reasons {
                finding = finding.because(code, detail(code));
            }
            finding
        })
        .collect()
}

/// The payment details in `text`, with the default [`Options`], sorted by
/// position and never overlapping.
///
/// Each [`Finding`] has `kind: Kind::Contact`, a `payment_*` label (see
/// [`labels`]), a `value` in plain form (an address as its checksum
/// spells it, a handle without "@" or "$", a card number masked to its last
/// four digits, a gift card's brand, and nothing for a recovery phrase or a
/// request for bank details), a span in `text`, and reasons.
///
/// ```
/// use targa_payments::find;
///
/// let found = find("Mom it's me, new phone. Send $900 via Zelle to 646-555-0177");
/// assert_eq!((found[0].label.as_str(), found[0].value.as_str()), ("payment_zelle", "6465550177"));
///
/// let found = find("card 4111 1111 1111 1111 exp 11/27 cvv 302");
/// assert_eq!(found[0].value, "**** 1111");
/// ```
///
/// Reads at most [`MAX_TEXT`] bytes. Never panics.
pub fn find(text: &str) -> Vec<Finding> {
    find_with(text, &Options::default())
}

/// [`find`], with options.
///
/// ```
/// use targa_payments::{find_with, Options};
///
/// let options = Options::new().labels(["payment_gift_card"]);
/// let found = find_with("buy 4 Steam cards of $100 and send me the codes", &options);
/// assert_eq!(found[0].value, "steam");
/// ```
pub fn find_with(text: &str, options: &Options) -> Vec<Finding> {
    run(text, options)
}
