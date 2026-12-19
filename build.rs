//! Emit the `vendored_ipadic` cfg: whether the compiled IPADIC dictionary
//! vendored under `packaging/vendor/ipadic/` is present to embed.
//!
//! Zero dependencies on purpose — the default build's dependency tree is a
//! documented promise (`Cargo.toml`, the feature comments), and a build
//! script's dependencies are compiled on every build, features or not.
//!
//! The cfg decides which dictionary source `src/structure/ipadic.rs` uses:
//! the vendored files embedded with `include_bytes!` when they are present
//! (every build from this repository), or the runtime directory named by
//! `MASK_STRUCTURE_DICTIONARY` when they are not (the crates.io package,
//! which excludes `packaging/`).

fn main() {
    // Declare the cfg so rustc's check-cfg lint does not warn on it.
    println!("cargo::rustc-check-cfg=cfg(vendored_ipadic)");
    let dir = std::path::Path::new("packaging/vendor/ipadic");
    if dir.join("metadata.json").is_file() {
        println!("cargo:rerun-if-changed={}", dir.display());
        println!("cargo:rustc-cfg=vendored_ipadic");
    }
}
