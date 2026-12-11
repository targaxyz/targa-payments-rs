# Changelog

All notable changes to this crate are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-11

### Added

- `find` and `find_with`: payment details in a text, as `Kind::Contact`
  findings with 25 `payment_*` labels, values in plain form, spans and
  reasons.
- Crypto addresses checked by their own checksums: Bitcoin (base58check,
  bech32, bech32m), EVM (EIP-55), TRON, TON (CRC-16 and raw), Solana,
  Litecoin, Dogecoin, XRP. SHA-256 and Keccak-256 written in the crate.
- Recovery phrases (BIP-39 words with their checksum, or with wallet words
  next to them) and requests for them; never echoed.
- Payment links and handles: PayPal, Cash App, Venmo, Zelle, Revolut, Wise,
  UPI, Alipay, WeChat Pay, Pix (CPF and CNPJ checked), QIWI, YooMoney.
- Gift-card requests, IBANs (mod-97 and length per country), card numbers
  (Luhn, network and length; masked), requests for bank details.
- Disguised values: full-width, invisible characters, cut into groups.
- `data/payments.json`, checked by the build script; corpora in five
  languages with a generator; a fuzz target and pathological-input tests.
