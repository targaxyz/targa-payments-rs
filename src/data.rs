//! Reads and checks `data/payments.json`: the payment apps and their words,
//! UPI handles, gift-card brands, the words of seed-phrase and bank-detail
//! requests, and IBAN lengths. The build script runs this same code on the
//! same file, so a mistake fails the build.

use std::collections::HashMap;

use crate::json::{self, Json};

/// What may follow an app's name as its handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Take {
    Email,
    UsPhone,
    CnPhone,
    RuPhone,
    AtHandle,
    Cashtag,
    WechatId,
    PixKey,
    YoomoneyWallet,
    Vpa,
    Link,
}

impl Take {
    fn parse(name: &str) -> Result<Take, String> {
        Ok(match name {
            "email" => Take::Email,
            "us_phone" => Take::UsPhone,
            "cn_phone" => Take::CnPhone,
            "ru_phone" => Take::RuPhone,
            "at_handle" => Take::AtHandle,
            "cashtag" => Take::Cashtag,
            "wechat_id" => Take::WechatId,
            "pix_key" => Take::PixKey,
            "yoomoney_wallet" => Take::YoomoneyWallet,
            "vpa" => Take::Vpa,
            "link" => Take::Link,
            other => return Err(format!("unknown handle kind \"{other}\"")),
        })
    }
}

/// One payment app.
#[derive(Debug, Clone)]
pub(crate) struct App {
    pub(crate) label: String,
    pub(crate) names: Vec<String>,
    pub(crate) links: Vec<String>,
    pub(crate) takes: Vec<Take>,
}

/// The whole data file, words already normalized.
#[derive(Debug, Clone)]
pub(crate) struct Data {
    pub(crate) apps: Vec<App>,
    pub(crate) wechat_payment_words: Vec<String>,
    pub(crate) upi_handles: Vec<String>,
    pub(crate) brands: Vec<(String, Vec<String>)>,
    pub(crate) card_words: Vec<String>,
    pub(crate) code_words: Vec<String>,
    pub(crate) gift_asks: Vec<String>,
    pub(crate) seed_words: Vec<String>,
    pub(crate) seed_context: Vec<String>,
    pub(crate) seed_asks: Vec<String>,
    pub(crate) bank_details: Vec<String>,
    pub(crate) bank_secrets: Vec<String>,
    pub(crate) bank_asks: Vec<String>,
    pub(crate) negations: Vec<String>,
    pub(crate) card_context: Vec<String>,
    pub(crate) solana_context: Vec<String>,
    pub(crate) iban_lengths: HashMap<String, usize>,
}

/// Every payment label, in a fixed order.
pub(crate) const LABELS: [&str; 25] = [
    "payment_btc",
    "payment_evm",
    "payment_tron",
    "payment_ton",
    "payment_sol",
    "payment_ltc",
    "payment_doge",
    "payment_xrp",
    "payment_seed_phrase",
    "payment_paypal",
    "payment_cashapp",
    "payment_venmo",
    "payment_zelle",
    "payment_revolut",
    "payment_wise",
    "payment_upi",
    "payment_alipay",
    "payment_wechat_pay",
    "payment_pix",
    "payment_qiwi",
    "payment_yoomoney",
    "payment_gift_card",
    "payment_iban",
    "payment_card",
    "payment_bank_account",
];

fn list(value: &Json, key: &str, normalize: &dyn Fn(&str) -> String) -> Result<Vec<String>, String> {
    let words = value.strings(key)?;
    let mut out: Vec<String> = Vec::new();
    for word in words {
        let n = normalize(word);
        if n.trim().is_empty() {
            return Err(format!("\"{key}\": empty word"));
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

fn section<'a>(root: &'a Json, key: &str) -> Result<&'a Json, String> {
    root.get(key).ok_or_else(|| format!("missing \"{key}\""))
}

impl Data {
    /// Reads the data file. `normalize` turns a word into the form the text
    /// is matched in (unmasked, lower case).
    pub(crate) fn load(text: &str, normalize: &dyn Fn(&str) -> String) -> Result<Data, String> {
        let root = json::parse(text)?;
        if root
            .get("version")
            .and_then(|v| if let Json::Num(n) = v { Some(*n) } else { None })
            != Some(1.0)
        {
            return Err("\"version\" must be 1".into());
        }
        let mut apps = Vec::new();
        for (label, app) in section(&root, "apps")?.members() {
            if !LABELS.contains(&label.as_str()) {
                return Err(format!("unknown label \"{label}\""));
            }
            let takes = app
                .strings("takes")?
                .into_iter()
                .map(Take::parse)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("{label}: {e}"))?;
            let links: Vec<String> = app.strings("links")?.into_iter().map(str::to_ascii_lowercase).collect();
            if takes.contains(&Take::Link) == links.is_empty() {
                return Err(format!("{label}: \"link\" in takes and the list of links go together"));
            }
            apps.push(App {
                label: label.clone(),
                names: list(app, "names", normalize).map_err(|e| format!("{label}: {e}"))?,
                links,
                takes,
            });
        }
        let gift = section(&root, "gift_cards")?;
        let mut brands = Vec::new();
        for (brand, _) in section(gift, "brands")?.members() {
            brands.push((brand.clone(), list(section(gift, "brands")?, brand, normalize)?));
        }
        let seed = section(&root, "seed")?;
        let bank = section(&root, "bank")?;
        let mut iban_lengths = HashMap::new();
        for (country, length) in section(&root, "iban_lengths")?.members() {
            let Json::Num(n) = length else {
                return Err(format!("iban_lengths: {country} needs a number"));
            };
            if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) || !(15.0..=34.0).contains(n) {
                return Err(format!("iban_lengths: bad entry {country}"));
            }
            iban_lengths.insert(country.clone(), *n as usize);
        }
        let data = Data {
            apps,
            wechat_payment_words: list(&root, "wechat_payment_words", normalize)?,
            upi_handles: root
                .strings("upi_handles")?
                .into_iter()
                .map(str::to_ascii_lowercase)
                .collect(),
            brands,
            card_words: list(gift, "card_words", normalize)?,
            code_words: list(gift, "code_words", normalize)?,
            gift_asks: list(gift, "asks", normalize)?,
            seed_words: list(seed, "words", normalize)?,
            seed_context: list(seed, "context", normalize)?,
            seed_asks: list(seed, "asks", normalize)?,
            bank_details: list(bank, "details", normalize)?,
            bank_secrets: list(bank, "secrets", normalize)?,
            bank_asks: list(bank, "asks", normalize)?,
            negations: list(&root, "negations", normalize)?,
            card_context: list(&root, "card_context", normalize)?,
            solana_context: list(&root, "solana_context", normalize)?,
            iban_lengths,
        };
        if let Some(secret) = data.bank_secrets.iter().find(|s| !data.bank_details.contains(s)) {
            return Err(format!("bank secret \"{secret}\" must also be a bank detail"));
        }
        Ok(data)
    }
}
