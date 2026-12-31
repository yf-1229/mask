# Vendored IPADIC dictionary (compiled files)

The morphological dictionary `mask structure` walks, in the compiled form
`lindera-dictionary` 6.2.0 loaders read. Committed so that a build from this
repository never fetches anything: the run-4 audit finding
`structure-feature-build-downloads-dictionary-from-lindera-dev` showed that
`lindera = { features = ["embed-ipadic"] }` made every cold structure
build download `mecab-ipadic-2.7.0-20250920.tar.gz` from
Lindera.dev, checked only against a hardcoded MD5, contradicting the
documented "no model download, no network" promise and leaving air-gapped
operators unable to cold-build the feature at all.

## Provenance

- Source: `mecab-ipadic-2.7.0-20250920.tar.gz` (MeCab IPADIC 2.7.0-20250920),
  as fetched by `lindera-ipadic` 6.2.0's build script from
  `https://Lindera.dev/mecab-ipadic-2.7.0-20250920.tar.gz`
  (upstream MD5 `a95c409f12f1023fce8ef91f991ef042`).
- Compiled by: `lindera-ipadic` 6.2.0's build script (`lindera-dictionary`
  6.2.0 `DictionaryBuilder`), format version 2 (see `metadata.json`).
- Integrity: `SHA256SUMS` in this directory records the sha256 of every file.
  `src/structure/ipadic.rs` pins the same hashes in a test over the embedded
  bytes, so a corrupted or swapped file fails the suite. The upstream MD5 is
  recorded here for provenance only; the pin that governs this repository is
  the sha256 manifest.
- License: see `COPYING` in this directory (NAIST / ICOT terms). The dictionary
  is not covered by this repository's MIT license.

## Regenerating

Only needed when bumping `lindera`/`lindera-dictionary` (pinned to `=6.2.0`
in `Cargo.toml`). Build once with the old dependency line
(`lindera = { version = "=6.2.0", optional = true, features = ["embed-ipadic"] }`),
then copy the nine files from
`target/debug/build/lindera-ipadic/*/out/lindera-ipadic/` here, regenerate
`SHA256SUMS` (`sha256sum * > SHA256SUMS` excluding itself), and re-run the
suite. `Metadata::validate_format_version()` refuses a format mismatch at
load time, so a stale vendored copy fails loudly rather than segmenting with
the wrong layout.

## Packaging

`packaging/` is in the crate's `exclude` list, so the crates.io package does
not carry these files (they would also exceed crates.io's per-file size
limit). Builds from the package therefore load the dictionary from the
directory named by `MASK_STRUCTURE_DICTIONARY` at runtime instead — see
`src/structure/ipadic.rs`.
