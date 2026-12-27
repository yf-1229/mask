# Contributing to mask

Thanks for taking a look. This is a small, opinionated project: the guarantee
("a detected value never leaves") is structural, and changes that weaken it are
rejected even when they are convenient.

## Getting set up

```sh
git clone https://github.com/yf-1229/mask.git && cd mask
cargo build            # debug binary at target/debug/mask
cargo test             # 280 tests
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check

cargo build --release && sh scripts/install-test.sh
                       # the .deb and install.sh, against a local mirror
```

The [Rust toolchain](https://rustup.rs) (1.88+) is all you need: no C compiler
step, no OpenSSL, no model download. The suite starts its own loopback fakes
(a judge endpoint, mock origins) and needs no network, no credentials, no config
and no vault: it writes its own temporary directories and fake judges.

## Tests

The default build runs 280 tests: 93 in the library, and the rest spread over
sixteen integration binaries (`tests/pipeline.rs`, `tests/cli.rs`,
`tests/dictionary.rs`, `tests/export.rs`, `tests/vault_cli.rs` and the others).
`cargo test` already includes the all-noun mode's own suite (317 in
total on Linux and macOS; four of those drive a real structurer process, so they
are Unix-only) — structure mode is in the default build, and
`cargo test --no-default-features` pins the opt-out;
`cargo test --features ocr` adds the image path. There is one `#[ignore]`d
test — the real PP-OCRv4 engine on a rendered page — which needs `--features ocr`,
a model directory in `MASK_OCR_MODELS`, and `cargo test -- --ignored`.

What the suite covers: the detection rules and their boundary guards, the
dictionary format and its priority over the built-in lexicon, the native name
detector, restore (including corrupted and unknown tokens), the judge and its
fail-closed answers, the interactive confirmation prompt, the output gate, the
vault round trip, the export's per-file exclusions and its symlink refusals, the
agent guard, the config and its environment overrides, and the masking canary:
the corpus at `tests/corpus/canary.txt` is data, so a case can be added without
Rust, and `tests/corpus.rs` checks that every expected value really occurs in its
own text. CI runs `cargo fmt --check`, `cargo clippy`, and the suite on Linux,
macOS and Windows.

## What a good change looks like

- **Tests first.** Every behaviour change needs a test. Security-relevant
  behaviour needs a test that fails loudly if the guarantee breaks — see the
  output-gate cases in `tests/cli.rs` and `tests/export.rs`, or the canary corpus
  (`tests/corpus/canary.txt`, checked by `tests/corpus.rs`) for the pattern
- **No new low roads.** Every path that writes masked output must pass through
  the same detection layers and the output gate. A feature that bypasses them
  will not be merged
- **Fail closed.** When in doubt, refuse, mask or exit non-zero. There is no
  `warn` mode to opt into
- **Numbers, not values.** Reports, logs and error messages must never contain
  real values, tokens or entity paths
- **No new runtime dependencies** without a clear reason. The dependency list is
  deliberately short (tokio, reqwest+rustls, argon2, xsalsa20poly1305, regex,
  serde, clap, tract-onnx behind `ocr`): every one of them has to be auditable,
  and the binary has to stay self-contained on all three platforms

## Style

- Rust 2021, `cargo fmt` clean, `clippy -D warnings` clean
- Comments explain *why*, not *what*; the codebase is written to be read by
  someone auditing it
- Platform neutrality: no `#[cfg(unix)]`-only shortcuts, no shelling out, no
  filesystem paths that assume `/` — CI builds and tests Windows, macOS and Linux
- Japanese and English are both fine in comments and docs. User-facing CLI output
  is Japanese today; keep it consistent within a surface

## Commits and pull requests

- One logical change per commit; the subject line says what changed and why
- Run `cargo test` and `cargo clippy --all-targets -- -D warnings` before
  pushing — CI runs the same on Linux, macOS and Windows
- In the pull request, state the threat-model impact: does this widen what can
  leave the machine? If yes, say so explicitly

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Packaging

Two front doors, one binary. Neither adds a second copy of it:

```sh
packaging/debian/build-deb.sh                       # -> dist/mask_<version>_<arch>.deb
scripts/install-test.sh                             # both doors, against a local mirror
```

- `packaging/debian/build-deb.sh` takes an already-built binary and writes a
  `.deb` with `dpkg-deb` alone — no `dpkg-buildpackage`, no debhelper. It derives
  `Architecture` from the ELF header and the `libc6` floor from the versioned
  symbols the binary imports, so the metadata cannot drift from the payload. The
  package ships the binary, the man page and the documents: **no service, no
  `/etc` configuration** — mask is a command, not a daemon, and the config names
  the dictionary and the judge. Two builds of one commit are byte-identical
  (`SOURCE_DATE_EPOCH` defaults to the commit time), which the test asserts
- `scripts/install.sh` is what `https://mask.branchead.com/install.sh` serves.
  The site copy is staged from this file at deploy time (`.github/workflows/deploy-site.yml`),
  so there is one script, not two. It must stay POSIX `sh`, verify against
  `SHA256SUMS`, and fail closed when the sums are missing
- `scripts/install-test.sh` is the CI gate for both. It builds the package,
  checks the metadata and payload against what the README promises, unpacks it,
  and drives the installer through the cases that must fail. `dpkg -i` runs there
  too, on a throwaway runner, behind `MASK_TEST_DPKG_INSTALL=1`
- A release is a tag: `.github/workflows/release.yml` builds Linux inside a
  Debian 12 container (so the glibc floor is the oldest one the project supports,
  not the newest runner's), builds macOS and Windows natively, and publishes the
  binaries, the `.deb`, stable `mask_<arch>.deb` aliases and `SHA256SUMS`

## Website

`site/index.html` — one static, self-contained page: what mask does, the two
shapes of use (one-way quick mask and the vault export), and an honest list of
what it cannot do. `site/en/index.html` is the same page in English at
<https://mask.branchead.com/en/>; the two carry `hreflang` alternates and a header
switch, so each is a single file with no shared asset to build. No JavaScript, no
CDN, no external font — please keep it that way (no CDN fonts, no analytics, no
third-party scripts).

`site/_headers` ships a strict CSP (`default-src 'none'`, inline style only,
`img-src 'self' data:`) that blocks every external request — including the RUM
beacon Cloudflare's edge injects into HTML responses — so "no external requests"
is enforced rather than promised.

It is deployed to <https://mask.branchead.com/> as an assets-only Cloudflare
Worker on its own subdomain; see `wrangler.jsonc`.

```sh
cp scripts/install.sh site/install.sh   # what the deploy workflow stages
python3 -m http.server 8877 -d site    # preview locally
npx wrangler deploy                    # publish (maintainers only)
```

The OGP card (`site/og.png`) is generated from `docs/og-card.html`:

```sh
google-chrome --headless=new --hide-scrollbars --window-size=1200,630 \
  --force-device-scale-factor=1 --screenshot=site/og.png \
  "file://$PWD/docs/og-card.html"
```

## License

Contributions are accepted under the [MIT License](LICENSE).
