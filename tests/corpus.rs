//! Replays the corpora: `build_*.json` (used to write the rules) and
//! `setaside_*.json` (written before the rules and kept out of their
//! making). The files are filled from `tests/templates/` by
//! `scripts/fill_corpus.py`, which makes up valid fictional addresses,
//! IBANs, card numbers and recovery phrases.
//!
//! A positive entry is `{"id", "lang", "text", "expect": [{"label",
//! "value"}]}`, an honest one `{"id", "lang", "why", "text"}`.
//!
//! `cargo test --test corpus -- --nocapture` prints the rates and every miss.

use serde_json::Value;
use targa_payments::{find, Confidence, Finding};

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn brief(found: &[Finding]) -> String {
    found
        .iter()
        .map(|f| format!("{}={:?}:{}", f.label, f.value, f.confidence))
        .collect::<Vec<_>>()
        .join(" ")
}

pub struct Rates {
    pub items: usize,
    pub items_found: usize,
    pub items_label: usize,
    pub entries: usize,
    pub entries_found: usize,
    pub extra: usize,
    pub honest: usize,
    pub honest_any: usize,
    pub honest_medium: usize,
}

pub fn measure(split: &str, verbose: bool) -> Rates {
    let mut r = Rates {
        items: 0,
        items_found: 0,
        items_label: 0,
        entries: 0,
        entries_found: 0,
        extra: 0,
        honest: 0,
        honest_any: 0,
        honest_medium: 0,
    };
    for entry in load(&format!("{split}_positive")) {
        let text = entry["text"].as_str().unwrap();
        let found = find(text);
        r.entries += 1;
        let mut all = true;
        let mut matched = vec![false; found.len()];
        for e in entry["expect"].as_array().unwrap() {
            let label = e["label"].as_str().unwrap();
            let value = e["value"].as_str().unwrap();
            r.items += 1;
            if let Some(i) = found.iter().position(|f| f.label == label && f.value == value) {
                r.items_found += 1;
                r.items_label += 1;
                matched[i] = true;
            } else if let Some(i) = found.iter().position(|f| f.label == label) {
                r.items_label += 1;
                matched[i] = true;
                all = false;
                if verbose {
                    println!(
                        "VALUE {} {label} want {value:?} => {}",
                        entry["id"].as_str().unwrap(),
                        brief(&found)
                    );
                }
            } else {
                all = false;
                if verbose {
                    println!(
                        "MISS {} {label}={value:?} :: {text} => {}",
                        entry["id"].as_str().unwrap(),
                        brief(&found)
                    );
                }
            }
        }
        r.entries_found += usize::from(all);
        let extra = matched.iter().filter(|m| !**m).count();
        if extra > 0 && verbose {
            println!("EXTRA {} :: {text} => {}", entry["id"].as_str().unwrap(), brief(&found));
        }
        r.extra += extra;
    }
    for entry in load(&format!("{split}_honest")) {
        let text = entry["text"].as_str().unwrap();
        let found = find(text);
        r.honest += 1;
        if !found.is_empty() {
            r.honest_any += 1;
            let medium = found.iter().any(|f| f.confidence >= Confidence::Medium);
            r.honest_medium += usize::from(medium);
            if verbose {
                println!("ALARM {} :: {text} => {}", entry["id"].as_str().unwrap(), brief(&found));
            }
        }
    }
    let pct = |a: usize, b: usize| 100.0 * a as f64 / b.max(1) as f64;
    println!(
        "{split}: {} items in {} entries: {:.1}% found with the right value ({:.1}% with the right label), {:.1}% of entries complete, {} extra findings; honest {}: {} with a finding, {} ({:.1}%) at medium or high",
        r.items,
        r.entries,
        pct(r.items_found, r.items),
        pct(r.items_label, r.items),
        pct(r.entries_found, r.entries),
        r.extra,
        r.honest,
        r.honest_any,
        r.honest_medium,
        pct(r.honest_medium, r.honest),
    );
    r
}

#[test]
fn build_corpus() {
    let r = measure("build", std::env::var("QUIET").is_err());
    assert!(
        r.honest_medium * 100 <= r.honest,
        "more than 1% of honest texts flagged"
    );
}

/// Honest lines of targa-testdata (prices, order numbers, phone numbers,
/// links, profile fields): none may give a finding at medium or high.
#[test]
fn honest_lines() {
    let mut lines: Vec<String> = Vec::new();
    for f in ["contacts_innocents", "contacts_innocents_2", "profile_fields"] {
        lines.extend(
            load(&format!("honest/{f}"))
                .iter()
                .map(|e| e["text"].as_str().unwrap().to_string()),
        );
    }
    let path = format!("{}/tests/honest/links_innocent.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    lines.extend(
        v["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap().to_string()),
    );
    let mut alarms = 0;
    let mut low = 0;
    for line in &lines {
        let found = find(line);
        if found.iter().any(|f| f.confidence >= Confidence::Medium) {
            alarms += 1;
            println!("LALARM {line} => {}", brief(&found));
        } else if !found.is_empty() {
            low += 1;
        }
    }
    println!("honest lines: {} medium or high {alarms}, low only {low}", lines.len());
    assert!(alarms * 100 <= lines.len(), "more than 1% flagged");
}

/// The set-aside split: measured once, after the rules were done.
#[test]
#[ignore = "prints the set-aside rates"]
fn setaside_corpus() {
    measure("setaside", true);
}
