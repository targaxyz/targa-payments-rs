//! Bank and card numbers, checked by their own check digits: IBAN
//! (ISO 13616, mod 97), card numbers (Luhn, with the issuer's prefix and
//! length), Brazilian CPF and CNPJ (for Pix keys) and US routing numbers
//! (ABA).

/// Is `text` (upper case, no spaces) an IBAN whose length fits its country
/// and whose check digits hold?
pub(crate) fn iban(text: &str, length_of: impl Fn(&str) -> Option<usize>) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 15 || bytes.len() > 34 {
        return false;
    }
    let head = bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit();
    if !head || !bytes[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return false;
    }
    if length_of(&text[..2]) != Some(bytes.len()) {
        return false;
    }
    let mut remainder: u32 = 0;
    for &b in bytes[4..].iter().chain(&bytes[..4]) {
        let value = if b.is_ascii_digit() {
            u32::from(b - b'0')
        } else {
            u32::from(b - b'A') + 10
        };
        remainder = if value >= 10 {
            (remainder * 100 + value) % 97
        } else {
            (remainder * 10 + value) % 97
        };
    }
    remainder == 1
}

/// The Luhn check over a string of ASCII digits.
pub(crate) fn luhn(digits: &str) -> bool {
    let mut sum = 0;
    for (i, b) in digits.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum % 10 == 0
}

/// The card network for a number of this prefix and length.
pub(crate) fn network(digits: &str) -> Option<&'static str> {
    let len = digits.len();
    let prefix = |n: usize| digits.get(..n).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    let (p1, p2, p3, p4, p6) = (prefix(1), prefix(2), prefix(3), prefix(4), prefix(6));
    let name = if (2200..=2204).contains(&p4) && len == 16 {
        "mir"
    } else if p1 == 4 && (len == 16 || len == 19) {
        "visa"
    } else if ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16 {
        "mastercard"
    } else if (p2 == 34 || p2 == 37) && len == 15 {
        "amex"
    } else if (p4 == 6011 || (644..=649).contains(&p3) || p2 == 65 || (622_126..=622_925).contains(&p6))
        && (16..=19).contains(&len)
    {
        "discover"
    } else if p2 == 62 && (16..=19).contains(&len) {
        "unionpay"
    } else if (3528..=3589).contains(&p4) && (16..=19).contains(&len) {
        "jcb"
    } else if (p2 == 36 || (300..=305).contains(&p3) || p2 == 38 || p2 == 39) && (14..=16).contains(&len) {
        "diners"
    } else if (p2 == 50 || (56..=58).contains(&p2) || p2 == 63 || p2 == 67) && (16..=19).contains(&len) {
        "maestro"
    } else {
        return None;
    };
    Some(name)
}

/// A Brazilian CPF (11 digits) whose two check digits hold. Numbers of one
/// repeated digit are not valid CPFs.
pub(crate) fn cpf(digits: &str) -> bool {
    let d: Vec<u32> = digits.bytes().map(|b| u32::from(b - b'0')).collect();
    if d.len() != 11 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let check = |n: usize| {
        let sum: u32 = (0..n).map(|i| d[i] * (n as u32 + 1 - i as u32)).sum();
        let r = sum * 10 % 11;
        if r == 10 {
            0
        } else {
            r
        }
    };
    check(9) == d[9] && check(10) == d[10]
}

/// A Brazilian CNPJ (14 digits) whose two check digits hold.
pub(crate) fn cnpj(digits: &str) -> bool {
    let d: Vec<u32> = digits.bytes().map(|b| u32::from(b - b'0')).collect();
    if d.len() != 14 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let check = |n: usize| {
        let weights: Vec<u32> = (0..n).map(|i| [2, 3, 4, 5, 6, 7, 8, 9][(n - 1 - i) % 8]).collect();
        let sum: u32 = (0..n).map(|i| d[i] * weights[i]).sum();
        let r = sum % 11;
        if r < 2 {
            0
        } else {
            11 - r
        }
    };
    check(12) == d[12] && check(13) == d[13]
}

/// A US routing number (9 digits) whose ABA checksum holds.
pub(crate) fn aba(digits: &str) -> bool {
    let d: Vec<u32> = digits.bytes().map(|b| u32::from(b - b'0')).collect();
    if d.len() != 9 || d.iter().all(|&x| x == 0) {
        return false;
    }
    let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
    sum % 10 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lengths(country: &str) -> Option<usize> {
        match country {
            "DE" | "GB" => Some(22),
            "FR" => Some(27),
            _ => None,
        }
    }

    #[test]
    fn ibans() {
        assert!(iban("DE89370400440532013000", lengths));
        assert!(iban("GB82WEST12345698765432", lengths));
        assert!(!iban("DE89370400440532013001", lengths));
        assert!(!iban("DE8937040044053201300", lengths));
        assert!(!iban("XX89370400440532013000", lengths));
    }

    #[test]
    fn cards() {
        assert!(luhn("4111111111111111") && network("4111111111111111") == Some("visa"));
        assert!(luhn("378282246310005") && network("378282246310005") == Some("amex"));
        assert!(luhn("5555555555554444") && network("5555555555554444") == Some("mastercard"));
        assert!(!luhn("4111111111111112"));
        assert_eq!(network("4111111111111"), None, "13-digit Visa numbers are retired");
        assert_eq!(network("2201382000000013"), Some("mir"));
    }

    #[test]
    fn brazil_and_us() {
        assert!(cpf("52998224725"));
        assert!(cpf("11144477735"));
        assert!(!cpf("52998224724"));
        assert!(!cpf("11111111111"));
        assert!(cnpj("12345678000195"));
        assert!(!cnpj("12345678000196"));
        assert!(aba("021000021"));
        assert!(!aba("021000022"));
    }
}
