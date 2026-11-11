// Smoke target: a small input checker in Rust.
use std::io::BufRead;
fn check(s: &str) -> bool { s.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32)) == 0x5a1e }
fn main() {
    let line = std::io::stdin().lock().lines().next().and_then(|l| l.ok()).unwrap_or_default();
    println!("{}", if check(line.trim()) { "accepted" } else { "rejected" });
}
