//! Prints the payment details found in a text.
//!
//!     cargo run --example show -- "send 0.1 btc to bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

fn main() {
    let text = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    for found in targa_payments::find(&text) {
        let codes: Vec<&str> = found.reasons.iter().map(|r| r.code.as_str()).collect();
        let written = found.span.and_then(|s| s.slice(&text)).unwrap_or("");
        println!(
            "{:<22} {:<7} {:?} [{}] {:?}",
            found.label,
            found.confidence,
            found.value,
            codes.join(", "),
            written
        );
    }
}
