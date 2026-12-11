//! Checks `data/payments.json` when the crate is built: a mistake fails the
//! build with the entry, before any test runs. The words are checked here
//! without unmasking; the crate unmasks them when it loads the file.

#![allow(dead_code)]

#[path = "src/data.rs"]
mod data;
#[path = "src/json.rs"]
mod json;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/data.rs");
    println!("cargo:rerun-if-changed=src/json.rs");
    println!("cargo:rerun-if-changed=data/payments.json");
    println!("cargo:rerun-if-changed=data/bip39-english.txt");
    let root = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let path = std::path::Path::new(&root).join("data/payments.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    if let Err(error) = data::Data::load(&text, &|w: &str| w.to_lowercase()) {
        panic!("data/payments.json: {error}");
    }
    let words = std::fs::read_to_string(std::path::Path::new(&root).join("data/bip39-english.txt"))
        .expect("the BIP-39 word list");
    let list: Vec<&str> = words.split_whitespace().collect();
    assert_eq!(list.len(), 2048, "the BIP-39 list has 2048 words");
    assert!(list.windows(2).all(|w| w[0] < w[1]), "the BIP-39 list is sorted");
}
