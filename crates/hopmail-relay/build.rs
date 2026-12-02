//! Rebuilds when the embedded web UI changes: `include_bytes!` tracks file contents, not which
//! files exist.

#![allow(
    clippy::disallowed_macros,
    reason = "Cargo reads build-script directives from stdout"
)]

fn main() {
    println!("cargo::rerun-if-changed=web-dist");
}
