//! Any text, any options: nothing may panic, and the findings must keep
//! their shape.
//!
//!     cargo +nightly fuzz run find

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use targa_payments::{find, find_with, labels, Confidence, Kind, Options};

#[derive(Arbitrary, Debug)]
struct Input {
    /// Pieces joined into the text: free text mixed with fragments the
    /// scanners care about, so the fuzzer reaches deep paths quickly.
    pieces: Vec<Piece>,
    floor: u8,
    only: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
enum Piece {
    Text(String),
    Known(u8),
    Number(u64),
}

const KNOWN: &[&str] = &[
    " ", "-", "\n", ".", ",", ":", "@", "$", "0x", "0:", "-1:", "bc1q", "bc1p", "ltc1", "1Boat", "3J98", "T", "r", "D",
    "L", "EQ", "UQ", "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
    "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T", "DE89 3704 0044 0532 0130 00", "4111 1111 1111 1111", "abandon ",
    "about", "seed phrase ", "enter your ", "never ", "zelle ", "venmo @", "cash app $", "paypal.me/", "revolut.me/",
    "wise.com/pay/me/", "upi ", "@ybl", "@oksbi", "pix ", "chave ", "529.982.247-25", "qiwi ", "+7 916 555 12 34",
    "yoomoney ", "4100 1222 3334 445", "支付宝 ", "微信支付 ", "微信号 ", "转账", "wxid_", "steam ", "gift card ", "codes ",
    "send ", "card number ", "cvv ", "routing ", "021000021", "\u{200b}", "ｂｃ１ｑ", "１", "é",
];

fuzz_target!(|input: Input| {
    let mut text = String::new();
    for piece in &input.pieces {
        match piece {
            Piece::Text(free) => text.push_str(free),
            Piece::Known(index) => text.push_str(KNOWN[*index as usize % KNOWN.len()]),
            Piece::Number(number) => text.push_str(&number.to_string()),
        }
    }
    let floor = [Confidence::Low, Confidence::Medium, Confidence::High][input.floor as usize % 3];
    let all = labels();
    let only: Vec<&str> = input.only.iter().map(|i| all[*i as usize % all.len()]).collect();
    let options = Options::new().min_confidence(floor).labels(only.iter().copied());
    for found in [find(&text), find_with(&text, &options)] {
        let mut last_end = 0;
        for finding in &found {
            assert_eq!(finding.kind, Kind::Contact);
            assert!(all.contains(&finding.label.as_str()));
            assert!(!finding.reasons.is_empty());
            assert!(finding.reasons.iter().all(|r| !r.code.is_empty() && !r.detail.is_empty()), "{finding:?}");
            let span = finding.span.expect("every finding has a span");
            assert!(span.start >= last_end && span.start < span.end, "{found:?} in {text:?}");
            assert!(span.slice(&text).is_some());
            last_end = span.end;
            match finding.label.as_str() {
                "payment_seed_phrase" | "payment_bank_account" => assert!(finding.value.is_empty()),
                "payment_card" => {
                    assert!(finding.value.starts_with("**** ") && finding.value.len() == 9);
                }
                _ => assert!(!finding.value.is_empty(), "{finding:?}"),
            }
        }
    }
    for finding in find_with(&text, &options) {
        assert!(finding.confidence >= floor);
        assert!(only.is_empty() || only.contains(&finding.label.as_str()));
    }
});
