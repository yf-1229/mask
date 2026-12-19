//! The IPADIC dictionary the segmenter walks, and where it comes from.
//!
//! Two sources, chosen at compile time by the `vendored_ipadic` cfg that
//! `build.rs` emits:
//!
//! - **Vendored** (every build from this repository): the compiled dictionary
//!   files under `packaging/vendor/ipadic/` are embedded with `include_bytes!`
//!   and loaded through `lindera-dictionary`'s public loaders — the same
//!   construction the upstream `embedded_dictionary!` macro generates, from
//!   bytes this repository pins by sha256 (`SHA256SUMS` next to the files,
//!   checked by the test at the bottom of this module). No dependency's build
//!   script fetches anything: a cold `--features structure` build from this
//!   repository needs no network, which is the promise the crate documents
//!   (the run-4 finding
//!   structure-feature-build-downloads-dictionary-from-lindera-dev had the
//!   opposite behavior behind `embed-ipadic`).
//! - **Named at runtime** (packages that exclude `packaging/`, such as the
//!   crates.io package): the directory named by `MASK_STRUCTURE_DICTIONARY`
//!   is loaded from the filesystem. Unset means a clear refusal — never a
//!   silent pass-through, and never a fetch.
//!
//! The data lives in `static`s, not `const`s, on purpose: a `const` body is
//! encoded into the crate metadata, which would put a copy of every dictionary
//! byte into `lib.rmeta` (the upstream macro documents the same trap).

use std::sync::Arc;

use lindera_dictionary::dictionary::character_definition::CharacterDefinition;
use lindera_dictionary::dictionary::connection_cost_matrix::ConnectionCostMatrix;
use lindera_dictionary::dictionary::metadata::Metadata;
use lindera_dictionary::dictionary::prefix_dictionary::PrefixDictionary;
use lindera_dictionary::dictionary::unknown_dictionary::UnknownDictionary;
use lindera_dictionary::dictionary::Dictionary;

#[cfg(vendored_ipadic)]
mod embedded {
    use super::*;

    // The byte ranges are typed `&[u8]` (not `&[u8; N]`) so the loaders'
    // `From<&'static [u8]>` impl applies and the data stays a zero-copy
    // static, exactly as in the upstream macro.
    static CHAR_DEFINITION_DATA: &[u8] =
        include_bytes!("../../packaging/vendor/ipadic/char_def.bin");
    // Aligned like the upstream macro, so the connection cost matrix can be
    // borrowed in place instead of decoded into an owned buffer.
    static CONNECTION_DATA: &[u8] =
        lindera_dictionary::include_bytes_aligned!("../../packaging/vendor/ipadic/matrix.mtx");
    static TRIE_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/dict.trie");
    static VALS_IDX_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/dict.valsidx");
    static VALS_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/dict.vals");
    static UNKNOWN_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/unk.bin");
    static WORDS_IDX_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/dict.wordsidx");
    static WORDS_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/dict.words");
    static METADATA_DATA: &[u8] = include_bytes!("../../packaging/vendor/ipadic/metadata.json");

    /// The sha256 manifest the vendored files are pinned by, embedded so the
    /// test below checks the bytes this binary actually carries.
    #[cfg(test)]
    static SHA256SUMS: &str = include_str!("../../packaging/vendor/ipadic/SHA256SUMS");

    /// Load the vendored dictionary from the embedded bytes.
    pub fn load() -> lindera_dictionary::LinderaResult<Dictionary> {
        let metadata = Metadata::load(METADATA_DATA)?;
        // Guards against a stale vendored copy: the loaders walk the binary
        // format, and a format mismatch must refuse rather than segment with
        // the wrong layout.
        metadata.validate_format_version()?;
        let prefix_dictionary = PrefixDictionary::load(
            TRIE_DATA,
            VALS_IDX_DATA,
            VALS_DATA,
            WORDS_IDX_DATA,
            WORDS_DATA,
        )?;
        let connection_cost_matrix = ConnectionCostMatrix::load(CONNECTION_DATA)?;
        let character_definition = CharacterDefinition::load(CHAR_DEFINITION_DATA)?;
        let unknown_dictionary = UnknownDictionary::load(UNKNOWN_DATA)?;
        Ok(Dictionary {
            prefix_dictionary: Arc::new(prefix_dictionary),
            connection_cost_matrix: Arc::new(connection_cost_matrix),
            character_definition: Arc::new(character_definition),
            unknown_dictionary: Arc::new(unknown_dictionary),
            metadata: Arc::new(metadata),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use sha2::Digest;

        /// Every embedded file hashes to the manifest entry next to it.
        ///
        /// This is the integrity pin for the vendored dictionary: the bytes
        /// are compile-time input, so the check runs over the very statics the
        /// binary carries — a corrupted, truncated or swapped file fails here
        /// even though `include_bytes!` itself cannot tell.
        #[test]
        fn the_embedded_bytes_match_the_sha256_manifest() {
            let files: &[(&str, &[u8])] = &[
                ("char_def.bin", CHAR_DEFINITION_DATA),
                ("matrix.mtx", CONNECTION_DATA),
                ("dict.trie", TRIE_DATA),
                ("dict.valsidx", VALS_IDX_DATA),
                ("dict.vals", VALS_DATA),
                ("unk.bin", UNKNOWN_DATA),
                ("dict.wordsidx", WORDS_IDX_DATA),
                ("dict.words", WORDS_DATA),
                ("metadata.json", METADATA_DATA),
            ];
            for (name, bytes) in files {
                let expected = SHA256SUMS
                    .lines()
                    .find_map(|line| {
                        let (hash, file) = line.split_once("  ")?;
                        (file == *name).then_some(hash)
                    })
                    .unwrap_or_else(|| panic!("{name} is not in SHA256SUMS"));
                let actual = format!("{:x}", sha2::Sha256::digest(bytes));
                assert_eq!(&actual, expected, "{name} does not match SHA256SUMS");
            }
        }
    }
}

/// The runtime source: the directory named by `MASK_STRUCTURE_DICTIONARY`,
/// for builds whose package does not carry the vendored files (crates.io
/// excludes `packaging/`). Compiled only when the vendored cfg is absent, so
/// a vendored build carries none of this.
#[cfg(not(vendored_ipadic))]
mod named {
    use std::path::Path;

    use super::*;

    /// The environment variable that names a compiled dictionary directory.
    pub const DICTIONARY_DIR_ENV: &str = "MASK_STRUCTURE_DICTIONARY";

    pub fn load() -> anyhow::Result<Dictionary> {
        let dir = std::env::var(DICTIONARY_DIR_ENV).map_err(|_| {
            anyhow::anyhow!(
                "this build has no embedded IPADIC dictionary (the vendored files under \
                 packaging/vendor/ipadic/ are not part of this package). Set {DICTIONARY_DIR_ENV} \
                 to a compiled lindera dictionary directory (format version 2, e.g. the one under \
                 packaging/vendor/ipadic/ in the mask repository), or build from the repository"
            )
        })?;
        Dictionary::load_from_path(Path::new(&dir)).map_err(|e| {
            anyhow::anyhow!("cannot load the dictionary from {dir} (${DICTIONARY_DIR_ENV}): {e}")
        })
    }
}

/// Load the dictionary from whichever source this build has.
///
/// Fails closed: no dictionary means no output, never a pass-through, and no
/// source ever downloads anything.
pub fn load() -> anyhow::Result<Dictionary> {
    #[cfg(vendored_ipadic)]
    {
        embedded::load().map_err(|e| anyhow::anyhow!("{e}"))
    }
    #[cfg(not(vendored_ipadic))]
    {
        named::load()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// The vendored directory is also a valid runtime source — this is what a
    /// published-package user points `MASK_STRUCTURE_DICTIONARY` at, and it
    /// drives the filesystem loader the fallback branch uses.
    #[test]
    fn the_vendored_directory_loads_from_the_filesystem() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/vendor/ipadic");
        let dictionary = Dictionary::load_from_path(&dir).expect("the vendored directory loads");
        assert_eq!(dictionary.metadata.name, "ipadic");
    }
}
