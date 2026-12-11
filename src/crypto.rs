//! Crypto addresses, checked by their own checksums: base58check (Bitcoin,
//! Litecoin, Dogecoin, TRON, XRP), bech32 and bech32m (Bitcoin and
//! Litecoin SegWit), EIP-55 (Ethereum and other EVM chains), TON's CRC-16,
//! and the 32-byte keys of Solana (which carry no checksum).

use crate::hash::{keccak256, sha256d};

const BITCOIN_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const RIPPLE_ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

/// A recognised address: its label, the value to report and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    pub(crate) label: &'static str,
    pub(crate) value: String,
    pub(crate) reason: &'static str,
    /// False for a form with no checksum (Solana keys, single-case EVM
    /// addresses): it is right in shape, not proven.
    pub(crate) checked: bool,
}

fn address(label: &'static str, value: String, reason: &'static str, checked: bool) -> Option<Address> {
    Some(Address {
        label,
        value,
        reason,
        checked,
    })
}

/// Base58 to bytes, or `None` for a character outside the alphabet.
pub(crate) fn base58(text: &str, alphabet: &[u8; 58]) -> Option<Vec<u8>> {
    if text.len() > 128 {
        return None;
    }
    let mut digits: Vec<u8> = Vec::with_capacity(text.len());
    for b in text.bytes() {
        let value = alphabet.iter().position(|&a| a == b)? as u32;
        // bytes = bytes * 58 + value, little-endian.
        let mut carry = value;
        for byte in digits.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            digits.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = text.bytes().take_while(|&b| b == alphabet[0]).count();
    let mut out = vec![0u8; zeros];
    out.extend(digits.iter().rev());
    Some(out)
}

/// The version byte and payload of a base58check string of 25 bytes.
fn base58check(text: &str, alphabet: &[u8; 58]) -> Option<(u8, Vec<u8>)> {
    let raw = base58(text, alphabet)?;
    if raw.len() != 25 {
        return None;
    }
    let (body, check) = raw.split_at(21);
    if sha256d(body)[..4] != *check {
        return None;
    }
    Some((body[0], body[1..].to_vec()))
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// A SegWit address: (human-readable part, witness version, program
/// length, uses bech32m).
fn segwit(text: &str) -> Option<(String, u8, usize, bool)> {
    if text.len() < 14 || text.len() > 90 {
        return None;
    }
    let has_lower = text.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = text.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let split = lower.rfind('1')?;
    let (hrp, rest) = (&lower[..split], &lower[split + 1..]);
    if hrp.is_empty() || rest.len() < 6 {
        return None;
    }
    let data: Vec<u8> = rest
        .bytes()
        .map(|b| CHARSET.iter().position(|&c| c == b).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let mut values: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|b| b & 31));
    values.extend(&data);
    let check = polymod(&values);
    let m = match check {
        1 => false,
        0x2bc8_30a3 => true,
        _ => return None,
    };
    let payload = &data[..data.len() - 6];
    let (&version, program5) = payload.split_first()?;
    // 5-bit groups to bytes; leftover bits must be zero padding.
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut program = Vec::new();
    for &v in program5 {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            program.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    let ok = match version {
        0 => !m && (program.len() == 20 || program.len() == 32),
        1..=16 => m && (2..=40).contains(&program.len()),
        _ => false,
    };
    ok.then(|| (hrp.to_string(), version, program.len(), m))
}

/// Is this an EIP-55 address whose capitals match its checksum?
fn eip55(hex40: &str) -> String {
    let lower = hex40.to_ascii_lowercase();
    let hash = keccak256(lower.as_bytes());
    lower
        .bytes()
        .enumerate()
        .map(|(i, b)| {
            let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
            if b.is_ascii_alphabetic() && nibble >= 8 {
                (b as char).to_ascii_uppercase()
            } else {
                b as char
            }
        })
        .collect()
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn base64_value(b: u8) -> Option<u8> {
    Some(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

/// A TON address in its 48-character user-friendly form.
fn ton_friendly(text: &str) -> bool {
    if text.len() != 48 {
        return false;
    }
    let mut bytes = Vec::with_capacity(36);
    for chunk in text.as_bytes().chunks(4) {
        let mut n: u32 = 0;
        for &b in chunk {
            match base64_value(b) {
                Some(v) => n = (n << 6) | u32::from(v),
                None => return false,
            }
        }
        bytes.extend_from_slice(&n.to_be_bytes()[1..]);
    }
    let tag_ok = matches!(bytes[0], 0x11 | 0x51 | 0x91 | 0xd1);
    let workchain_ok = matches!(bytes[1], 0x00 | 0xff);
    let crc = crc16_xmodem(&bytes[..34]).to_be_bytes();
    tag_ok && workchain_ok && crc == bytes[34..36]
}

/// The address `text` is, if any. `text` is one candidate string: no
/// spaces, already joined from its pieces.
pub(crate) fn recognise(text: &str) -> Option<Address> {
    let len = text.len();
    // EVM: 0x and 40 hexadecimal digits.
    if len == 42 && (text.starts_with("0x") || text.starts_with("0X")) {
        let hex = &text[2..];
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let canonical = eip55(hex);
        let mixed = hex.bytes().any(|b| b.is_ascii_lowercase()) && hex.bytes().any(|b| b.is_ascii_uppercase());
        if mixed {
            return (canonical == hex).then(|| Address {
                label: "payment_evm",
                value: format!("0x{canonical}"),
                reason: "eip55_checksum",
                checked: true,
            });
        }
        return address("payment_evm", format!("0x{canonical}"), "evm_hex", false);
    }
    // TON raw form: workchain, colon, 64 hexadecimal digits.
    if let Some(hex) = text.strip_prefix("0:").or_else(|| text.strip_prefix("-1:")) {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return address("payment_ton", text.to_ascii_lowercase(), "ton_raw", true);
        }
        return None;
    }
    if ton_friendly(text) {
        return address("payment_ton", text.to_string(), "ton_crc16", true);
    }
    // SegWit.
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("ltc1") {
        let (hrp, _, _, m) = segwit(text)?;
        let label = if hrp == "bc" { "payment_btc" } else { "payment_ltc" };
        return address(
            label,
            lower,
            if m { "bech32m_checksum" } else { "bech32_checksum" },
            true,
        );
    }
    if !(25..=44).contains(&len) {
        return None;
    }
    if text.starts_with('r') {
        if let Some((0, _)) = base58check(text, RIPPLE_ALPHABET) {
            return address("payment_xrp", text.to_string(), "base58check", true);
        }
    }
    if let Some((version, _)) = base58check(text, BITCOIN_ALPHABET) {
        let label = match version {
            0x00 | 0x05 => "payment_btc",
            0x30 | 0x32 => "payment_ltc",
            0x1e | 0x16 => "payment_doge",
            0x41 => "payment_tron",
            _ => return None,
        };
        return address(label, text.to_string(), "base58check", true);
    }
    // Solana: a base58 public key of 32 bytes, with letters of both cases.
    if len >= 32 {
        let mixed = text.bytes().any(|b| b.is_ascii_lowercase()) && text.bytes().any(|b| b.is_ascii_uppercase());
        if mixed && base58(text, BITCOIN_ALPHABET).is_some_and(|raw| raw.len() == 32) {
            return address("payment_sol", text.to_string(), "solana_key", false);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_addresses() {
        let btc = recognise("1BoatSLRHtKNngkdXEeobR76b53LETtpyT").unwrap();
        assert_eq!(btc.label, "payment_btc");
        assert!(recognise("1BoatSLRHtKNngkdXEeobR76b53LETtpyU").is_none());
        assert_eq!(
            recognise("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap().reason,
            "bech32_checksum"
        );
        assert_eq!(
            recognise("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap().value,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        );
        let taproot = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        assert_eq!(recognise(taproot).unwrap().reason, "bech32m_checksum");
        // A wrong last character fails the checksum.
        assert!(recognise("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_none());
        let eth = recognise("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        assert_eq!((eth.label, eth.checked), ("payment_evm", true));
        assert!(recognise("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD").is_none());
        let lower = recognise("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        assert_eq!(lower.value, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
        assert!(!lower.checked);
        assert_eq!(
            recognise("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap().label,
            "payment_xrp"
        );
        assert_eq!(
            recognise("TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW").unwrap().label,
            "payment_tron"
        );
        assert!(recognise("0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8").is_some());
        assert_eq!(
            recognise("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N")
                .unwrap()
                .label,
            "payment_ton"
        );
        assert!(recognise("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2M").is_none());
        assert_eq!(
            recognise("4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T").unwrap().label,
            "payment_sol"
        );
    }

    #[test]
    fn look_alikes() {
        // Hashes, ids and hexadecimal numbers are not addresses.
        assert!(recognise("c17bee71e060cb29c711dc8757bc9869ae34d0a5").is_none());
        assert!(recognise("0xb067e82ff9225c45509ea70fc81499237155ba41639c368a47b092217dc0149b").is_none());
        assert!(recognise("QvEniRDeoaBY87JUY1x6y6L5").is_none());
        assert!(recognise("5faa371e-3293-4535-aba2-8e4de563bc82").is_none());
        assert!(recognise("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_none());
    }
}
