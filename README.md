# targa-payments

[![CI](https://github.com/targaxyz/targa-payments-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/targaxyz/targa-payments-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/targa-payments.svg)](https://crates.io/crates/targa-payments)
[![docs.rs](https://docs.rs/targa-payments/badge.svg)](https://docs.rs/targa-payments)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Find payment details in messages and profiles: crypto addresses checked by their checksums, pasted recovery phrases, payment handles and links, gift-card requests, IBANs, card numbers and requests for bank details, in Rust.

Most scams end with a payment that leaves the platform: a wallet address,
"Zelle me at this number", "buy four Steam cards and send me the codes", a
Pix key, "type your 12-word phrase to verify your wallet". This crate reads
a message and returns each of them with a label, the value in plain form,
where it sits, how sure it is and why.

It checks before it reports. A Bitcoin, Litecoin, Dogecoin, TRON or XRP
address must pass its base58check checksum, a SegWit address its bech32 or
bech32m checksum, a mixed-case Ethereum address its EIP-55 checksum, a TON
address its CRC-16, an IBAN its mod-97 check, a card number its Luhn digit
and its network's prefix and length. So commit hashes, transaction hashes,
UUIDs, order numbers and a broken address copied from the docs stay quiet.
Values written to get past a filter are read too: full-width characters,
invisible characters, an address cut into groups or halves.

## Install

```sh
cargo add targa-payments
```

Rust 1.71 or later. No `unsafe`. To serialize findings, turn on the `serde`
feature.

## Example

```rust
use targa_payments::{find, Confidence};

let text = "deposit 50 usdt to TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW then send the screenshot";
let found = find(text);
assert_eq!(found[0].label, "payment_tron");
assert_eq!(found[0].value, "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW");
assert_eq!(found[0].confidence, Confidence::High);
assert!(found[0].has_reason("base58check"));

// Cut into groups and full of invisible characters: still found.
let found = find("send to 0x5aAe\u{200b}b6053F3E94C9b9A 09f33669435E7Ef1BeAed now");
assert_eq!(found[0].value, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
assert!(found[0].has_reason("disguised"));

// Card numbers are masked; a recovery phrase is never echoed.
assert_eq!(find("card 4111 1111 1111 1111 exp 11/27 cvv 302")[0].value, "**** 1111");
let found = find("my wallet phrase: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
assert_eq!((found[0].label.as_str(), found[0].value.as_str()), ("payment_seed_phrase", ""));

// Handles named next to the app, requests in five languages.
assert_eq!(find("Zelle me at 646-555-0177")[0].value, "6465550177");
assert_eq!(find("buy 4 Steam cards of $100 and send me the codes")[0].value, "steam");
assert_eq!(find("Faz um Pix pra chave 529.982.247-25")[0].label, "payment_pix");
assert_eq!(find("Скиньте номер карты, CVC и срок")[0].label, "payment_bank_account");

// Honest text is left alone.
assert!(find("pushed c17bee71e060cb29c711dc8757bc9869ae34d0a5, CI is green").is_empty());
assert!(find("$MSFT earnings Thursday, I paid with PayPal yesterday").is_empty());
```

`cargo run --example show -- "text"` prints what is found in a text.

## What it finds

`find(text)` returns a `Vec<Finding>` sorted by position, never
overlapping. `find_with(text, &Options)` takes a confidence floor and a list
of labels. `labels()` and `reasons()` list the labels and reason codes.

`Finding` is the result type shared by the Targa tools
([targa-finding](https://github.com/targaxyz/targa-rs)), re-exported here
with `Kind`, `Confidence`, `Span` and `Reason`. Findings have
`kind: Kind::Contact`: like a phone number, a wallet or a payment handle is
a way to take the deal off the platform. (targa-finding's `Kind` has no
payment kind, and adding one would have split the shared type in two;
`payment_` in the label tells them apart.)

| `label` | What is found | `value` |
|---|---|---|
| `payment_btc` | Bitcoin: `1…` and `3…` (base58check), `bc1q…` (bech32), `bc1p…` (bech32m). | The address; SegWit in lower case. |
| `payment_evm` | Ethereum and other EVM chains: `0x` and 40 hex digits. Mixed case must pass EIP-55; one case carries no checksum (`Medium`). | The address with its EIP-55 capitals. |
| `payment_tron` | TRON `T…` (base58check). | The address. |
| `payment_ton` | TON user-friendly `EQ…`/`UQ…` (CRC-16) and raw `0:…`. | The address. |
| `payment_sol` | Solana: base58 that decodes to a 32-byte key. No checksum: `Medium`, `High` with "solana", "sol" or "phantom" next to it. | The address. |
| `payment_ltc` | Litecoin `L…`, `M…` (base58check), `ltc1…` (bech32). | The address. |
| `payment_doge` | Dogecoin `D…`, `A…`, `9…` (base58check). | The address. |
| `payment_xrp` | XRP `r…` (base58check, XRP alphabet). | The address. |
| `payment_seed_phrase` | 12 to 24 words of the BIP-39 list in a row (spaces, commas or numbering between them), or a request to type or send a recovery phrase ("enter your 12-word recovery phrase", "введите сид-фразу", "请输入您的助记词"). | Always empty. |
| `payment_paypal` | `paypal.me/…`, or PayPal named with an email. | The name or email. |
| `payment_cashapp` | `cash.app/$…`, or Cash App named with a `$cashtag`. A `$cashtag` alone is a ticker ("$AAPL") and is left alone. | The cashtag without "$". |
| `payment_venmo` | `venmo.com/u/…`, or Venmo named with an `@handle`. | The handle without "@". |
| `payment_zelle` | Zelle named with a US phone number or an email. | Ten digits, or the email. |
| `payment_revolut` | `revolut.me/…`, or Revolut or a revtag named with an `@handle`. | The handle. |
| `payment_wise` | `wise.com/pay/me/…`. | The name. |
| `payment_upi` | A UPI address: a name and a known UPI handle (`name@okaxis`, `98…@ybl`), or `upi://pay?pa=…`. | The address. |
| `payment_alipay` | Alipay (支付宝) named with a Chinese phone number or an email, or a `qr.alipay.com` link. | The number or email. |
| `payment_wechat_pay` | WeChat Pay (微信支付, 微信转账) named with a WeChat ID, or WeChat named with an ID and a word about paying next to it. | The ID. |
| `payment_pix` | Pix or "chave" named with a key: a CPF or CNPJ (check digits checked), a Brazilian mobile number, an email or a random key. | Digits, the email or the key. |
| `payment_qiwi` | QIWI named with a Russian phone number, or a `qiwi.com/n/` link. | The number from 7. |
| `payment_yoomoney` | YooMoney (ЮMoney, Яндекс.Деньги) named with a wallet number (4100…). | The wallet number. |
| `payment_gift_card` | A gift-card brand, a card word, and a request for its codes, PINs or the numbers on the back. | The brand ("steam", "apple", "google play", "razer gold"…). |
| `payment_iban` | An IBAN of the right length for its country whose mod-97 check holds, plain or in groups. | The IBAN, upper case, no spaces. |
| `payment_card` | A card number of a known network and length whose Luhn digit holds. `Medium`; `High` with a word about cards next to it. | `**** ` and the last four digits. |
| `payment_bank_account` | A request for bank or card details: two details together ("card number, expiry and CVV", "номер счёта и БИК") or one with a request ("give me your account number"), or a checked US routing number. Not reported when the card number or IBAN itself is in the text. | Always empty. |

Reason codes:

| Code | Meaning |
|---|---|
| `base58check`, `bech32_checksum`, `bech32m_checksum`, `eip55_checksum`, `ton_crc16` | The address's own checksum holds. |
| `evm_hex`, `ton_raw`, `solana_key` | Right in form; the form carries no checksum. |
| `chain_named` | The chain or wallet is named next to it. |
| `bip39_checksum` | List words whose BIP-39 checksum holds. |
| `bip39_words` | List words next to words about a wallet or a phrase. |
| `seed_request` | Asks to type, send or confirm a recovery phrase. |
| `payment_link` | A link in the app's own form. |
| `app_named` | The payment app is named next to it. |
| `upi_handle` | A UPI address with a known handle. |
| `pix_key`, `valid_cpf`, `valid_cnpj` | A Pix key; a CPF or CNPJ whose check digits hold. |
| `gift_card_request` | A gift-card brand and a request for its codes. |
| `iban_checksum` | Right length for the country, mod-97 holds. |
| `luhn_valid`, `card_named` | Luhn and network hold; a word about cards stands next to it. |
| `bank_detail_request`, `secret_requested`, `routing_checksum` | Asks for bank or card details; one of them is a secret (CVV, PIN, banking login, one-time code); a routing number whose ABA checksum holds. |
| `disguised` | Written to get past a filter: spaced, split, full-width or with invisible characters. |

Codes do not change between releases; the sentences may.

## Confidence

| Level | When | What to do with it |
|---|---|---|
| `High` | A value proven by its checksum, a payment link, a handle with its app named, a gift-card or bank-detail request that asks for a secret, a recovery phrase with its checksum and a word about wallets. | A payment detail. Safe to act on automatically: hold the message, warn the reader. |
| `Medium` | Right in form with no checksum (Solana keys, one-case EVM addresses), a card number with nothing about cards near it, a request for a recovery phrase or bank details. | Likely. Count it as a signal or send it to review. |
| `Low` | Twelve list words that pass the BIP-39 checksum with nothing about a wallet near them (one in sixteen random phrases pass). | Use only together with other signals. |

A request is not reported when a negation such as "never", "nunca",
"никогда" or 绝不 stands before it in the sentence, so "we will never ask
for your recovery phrase or card PIN" stays quiet.

## Measured

Corpora in `tests/`, written by hand in English, Spanish, Portuguese,
Russian and Chinese with placeholders where an address, IBAN, card number or
phrase goes; `scripts/fill_corpus.py` fills them with valid fictional
values, or broken ones for the look-alikes, and disguises them as the
placeholder says. `cargo test --test corpus -- --nocapture` prints the
rates and every miss.

| Corpus | Entries | Result |
|---|---|---|
| `build_positive.json`: messages that carry payment details (310 items, all 25 labels) | 300 | 99.4% of the items found with the right label and value; 0 findings that were not expected |
| `build_honest.json`: hard honest messages (hashes, ids, broken addresses, tickers, card endings, gift cards as presents, payment apps named in passing) | 300 | 0 at medium or high, 1 at low |
| `setaside_positive.json`: written before the rules and kept out of their making | 120 | 126 items: 98.4% found with the right label and value; 0 unexpected findings. The 2 misses: a Spanish gift-card request in words the lists lack ("me pasas los códigos"), and a TON address cut into groups where a group ends in its own dash |
| `setaside_honest.json` | 120 | 0 with any finding |
| `tests/honest/`: honest lines and profile fields of targa-testdata (prices, phone numbers, order numbers, links, bios) | 2,556 | 1 at medium or high (a Discover test number written as a voucher), 0 at low |

The building corpora were used to write the rules, so their figures show
that nothing regressed. The set-aside figures are the honest estimate: they
were measured once, after the rules were done. `cargo test` fails if more
than 1% of the honest entries gives a finding at medium or high.

## Limits

Said plainly, this is what it does not catch or gets wrong:

- **Handles need their app.** "@nate-demo" alone is not a payment handle;
  "venmo @nate-demo" is. A name too far from the handle (more than a few
  words) is missed.
- **No checksum, no proof.** Solana keys and one-case EVM addresses are
  right in form only. Any 32-byte base58 string in a message is reported as
  a Solana key at `Medium`.
- **Card numbers are real numbers.** A Luhn-valid number of a known network
  in honest text (a test card, a printed sample) is reported at `Medium`.
- **Requests are word lists.** Bank-detail and recovery-phrase requests are
  found by words in five languages; a request in other words is missed
  ("me manda os números").
- **Addresses disguised beyond spacing.** Look-alike letters of other
  alphabets inside an address, an address spelled out in words, or one cut
  into uneven pieces are missed.
- **Other chains and banks.** Bitcoin Cash, Monero, Cardano, Polkadot,
  Cosmos addresses, and bank account numbers other than IBAN are not
  recognised (a bank-detail request around them is).
- **Images and voice.** Text only. A QR code needs a QR decoder first
  ([targa-qr](https://github.com/targaxyz/targa-qr-rs)).

No function panics and there is no `unsafe` code. The scanners are written
by hand: a candidate joins at most fourteen pieces and is at most 100 bytes
long, and each word list is searched once, so the time taken grows in step
with the length of the text; each text is read up to `MAX_TEXT` (32 KiB).
`tests/pathological.rs` runs 100 kB inputs chosen to break that, and
`fuzz/` holds a fuzz target.

## How it compares

- Address libraries such as [`bitcoin`](https://crates.io/crates/bitcoin),
  [`alloy-primitives`](https://crates.io/crates/alloy-primitives) or
  [`iban_validate`](https://crates.io/crates/iban_validate) parse and
  validate one value you already have, with the full rules of their
  format. Choose them when you hold an address and need its script type,
  network or bytes. They do not search free text, undo disguises or know
  Pix keys and gift-card requests; this crate does, and validates only as
  far as finding needs.
- Pattern lists (regular expressions for "an address", "a card number")
  find candidates and cannot tell an address from a hash or a card from an
  order number. Every value here is checked by its own check digits.

No speed comparison was made.

## Dependencies

- [`targa-finding`](https://github.com/targaxyz/targa-rs): the result type,
  shared with the other Targa tools. No dependencies of its own.
- [`targa-unmask`](https://github.com/targaxyz/targa-unmask-rs): undoes
  full-width and invisible characters before scanning, and maps spans back.
- [`serde`](https://crates.io/crates/serde), optional, through the `serde`
  feature.

No hashing, base58, bech32 or regular expression crate: SHA-256,
Keccak-256, the decoders and the checks are part of the crate and tested
against published vectors. `serde_json` is used by the tests only.

## Data files

**`data/payments.json`**: the payment apps (`names`, `links`, and the
handle kinds each takes), WeChat's payment words, UPI handles, gift-card
brands with their card words, code words and requests, the words of
recovery-phrase and bank-detail requests, negations, words about cards and
Solana, and IBAN lengths per country. Words are matched without regard to
case or accents, whole words for letters and as substrings for Chinese.
The build script checks the file. Adding a payment app, a UPI handle or a
gift-card brand needs no Rust.

**`data/bip39-english.txt`**: the BIP-39 English word list (2048 words).

**The corpora**: templates under `tests/templates/` (JSON lines); run
`python3 scripts/fill_corpus.py` (needs `pycryptodome`) after editing one.
A positive entry is `{"id", "lang", "text", "expect": [{"label", "value"}]}`,
an honest one `{"id", "lang", "why", "text"}`. Placeholders: `{BTC_P2PKH}`,
`{BTC_BECH32}`, `{ETH}`, `{TRON}`, `{TON}`, `{SOL}`, `{SEED12}`, `{IBAN_DE}`,
`{CARD_VISA}`… and broken look-alikes `{BTC_BAD}`, `{ETH_BADCASE}`, `{HEX64}`,
`{CARD_BAD}`, `{IBAN_BAD}`…, with disguises `:spaced`, `:dashed`,
`:fullwidth`, `:zw`, `:split`, `:upper`.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo +1.71 test --locked --all-features             # the oldest supported Rust
cargo +nightly fuzz run find -- -max_total_time=60   # needs cargo-fuzz
cargo test --test corpus -- --nocapture              # the rates and every miss
```

## Licence

MIT, see [LICENSE](LICENSE).

Built and used by [Targa](https://targa.dev)
