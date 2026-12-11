//! Inputs built to make a careless scanner slow. A text is read up to
//! `MAX_TEXT` bytes, a candidate joins at most fourteen pieces and is at
//! most 100 bytes long, and every word list is searched once, so 100 kB of
//! any of these takes milliseconds. The limits leave room for a slow
//! machine.

use std::time::{Duration, Instant};

use targa_payments::{find, MAX_TEXT};

const SIZE: usize = 100_000;
const LIMIT: Duration = Duration::from_secs(2);

fn fill(piece: &str, size: usize) -> String {
    piece.repeat(size / piece.len() + 1)
}

const PIECES: &[&str] = &[
    "a",
    "a ",
    "1",
    "1 ",
    "1111 ",
    "1-",
    "4111 ",
    "0x",
    "0xab ",
    "abcd ",
    "ABcd ",
    "1Boa ",
    "bc1q",
    "bc1q ",
    "T",
    "r",
    "EQ",
    "0:",
    "-1:",
    "@",
    "a@b ",
    "a@ybl ",
    "$a ",
    "$",
    "pix ",
    "chave ",
    "zelle ",
    "zelle 1",
    "venmo @",
    "paypal.me/",
    "paypal.me/a ",
    "cash.app/$",
    "qiwi 7",
    "4100 ",
    "微信",
    "微信支付",
    "支付宝 1",
    "abandon ",
    "abandon, ",
    "1. abandon ",
    "seed phrase ",
    "steam card code send ",
    "card number cvv ",
    "DE89 ",
    "GB82 WEST ",
    "\u{200b}",
    "１",
    "-",
    " ",
    "\n",
    ".",
    "never ",
    "никогда ",
];

#[test]
fn long_inputs_finish_fast() {
    for piece in PIECES {
        let input = fill(piece, SIZE);
        let start = Instant::now();
        let found = find(&input);
        let took = start.elapsed();
        assert!(took < LIMIT, "{piece:?} repeated took {took:?}");
        for f in &found {
            let span = f.span.expect("every finding has a span");
            assert!(span.end <= MAX_TEXT + 8);
            assert!(span.slice(&input).is_some());
        }
    }
}

#[test]
fn one_long_token_of_each_kind() {
    for c in ['a', '1', 'f', '0', '@', '$', '一', 'я', '１', '_', '-', 'x'] {
        let input: String = std::iter::repeat(c).take(SIZE).collect();
        let start = Instant::now();
        find(&input);
        assert!(start.elapsed() < LIMIT, "{c:?}");
    }
}
