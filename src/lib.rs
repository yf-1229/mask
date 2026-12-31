//! mask — turn sensitive data into data you can use, without the real values.
//!
//! Real names never leave the machine, and mask keeps the way back. This crate
//! is the whole tool: the detection/judging/replacement/restore pipeline, the
//! vault that makes a masked working copy restorable, and the error-free shell
//! entrance used by the `mask` binary.
//!
//! Three layers, and nothing else:
//!
//! 1. **Detection** — rules, a user dictionary and a lexicon ([`detect`]),
//!    followed by a local correctness judge and a human's confirmation
//!    ([`judge`]).
//! 2. **Pseudonymization and restore** — an in-process mapping table
//!    ([`replace`]) plus the sealed vault ([`vault`], [`sealed`]).
//! 3. **The CLI** ([`cli`]) — quick mask, check, audit, export and restore.
//!
//! There is no server and no proxy: mask 2.0 produces masked data and gets out
//! of the way.

pub mod cli;
pub mod config;
pub mod constitutive;
pub mod detect;
pub mod export;
pub mod gate;
pub mod guard;
pub mod images;
pub mod judge;
pub mod normalize;
pub mod replace;
pub mod restore;
pub mod sealed;
pub mod session;
/// Structure mode (feature `structure`, on by default): mask every noun, keep the frame.
#[cfg(feature = "structure")]
pub mod structure;
pub mod terminal;
pub mod types;
pub mod vault;

pub use session::Session;
pub use types::{DetectionResult, Entity, EntityType, Source};

/// Install the process-wide rustls crypto provider exactly once.
///
/// The update check and the local judge talk HTTPS without OpenSSL or cmake, so
/// the binary stays self-contained on Windows/macOS/Linux.
pub fn install_crypto_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // rustls 0.23.48 deprecated the *ring* provider with "no support for
        // post-quantum algorithms": X25519MLKEM768 lives only in the aws-lc-rs
        // provider, and aws-lc-sys needs cmake and, on Windows, NASM to build.
        // A pure-Rust tree is the promise here — one `cargo install`, no
        // OpenSSL, no cmake, the same on Windows, macOS and Linux — so TLS
        // stays on *ring* and negotiates the classic X25519/P-256/P-384 groups.
        // The cost is post-quantum key exchange, against a release feed and a
        // judge endpoint that is loopback unless a human allowed otherwise.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
