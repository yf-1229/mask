# Changelog

Notable changes to `mask`. The guarantee is stable; the surface is versioned.

## Unreleased

### New — `mask constitutive <a|b|f|auto>`, a language-agnostic deny-by-default mode

- New subcommand `mask constitutive <a|b|f|auto> [--capacity N]`: bytes on stdin,
  masked bytes on stdout, one-way like `mask structure`. Everything that is not
  one of the four ASCII whitespace bytes is content, and every maximal content
  run becomes one token `⟦T<n>⟧` / `⟦B<n>⟧` / `⟦V<n>⟧`, so the guarantee is
  constitutive — a sensitive value containing any content character never
  survives in the clear. `a` requires valid UTF-8, `b` masks raw bytes
  (invalid UTF-8 included), `f` masks every literal of JSON / CSV / TSV / logfmt
  (keys included) and falls back to `a`/`b` when the input is not certainly one
  of those formats, `auto` picks the path and reports it on stderr. Token
  identity is exact-match only, ids are drawn without replacement from a per-run
  CSPRNG pool (lazy Fisher-Yates), capacity
  defaults to 65536 (hard bound 1000000) and any failure — invalid UTF-8 in `a`,
  capacity exceeded, failed pre-write invariant check — writes nothing to stdout
  and exits 1. Known limits, documented in `README.md` / `README.ja.md`: a
  whitespace-only value survives, whitespace layout (token count, repetition)
  still leaks structure, and the CLI is one-way (the core API returns the
  mapping; restoring with it reproduces the input byte-for-byte). No dictionary
  or language data, so the mode is available in `--no-default-features` builds
  too

### Changed — structure mode is in the default build

- `structure` moved from an opt-in Cargo feature to a default one
  (`default = ["structure"]` in `Cargo.toml`). Every default build now ships
  `mask structure`, and the release binaries, the .deb and the install.sh
  builds all embed the vendored IPADIC dictionary (`packaging/vendor/ipadic/`,
  about 46 MB of binary size). `--no-default-features` removes the mode and
  `mask structure` then refuses clearly and exits 1 rather than masking less;
  `--features structure` is still accepted and is a no-op on top of the
  default. The crates.io package excludes `packaging/`, so
  `cargo install mask-gateway` builds the mode without the dictionary and
  `mask structure` refuses (fail-closed) unless `MASK_STRUCTURE_DICTIONARY`
  names one. CI's default smoke now runs structure mode; the former
  `--features structure` job was turned into a `--no-default-features` job
  that pins the refusal

### New — `mask check --strict`

- `mask check --strict` exits 1 when a likely miss was found in the text — the
  same gate `mask audit --strict` gives a docs CI, now available on a one-off
  text. The masked text is still printed; only the exit code moves. Documented
  in `README.md` / `README.ja.md`
- The kana gate's keep list was deliberately **not** grown (no verb endings
  く/ぐ/す/つ/ぶ/む/る/て, no trailing-particle trim): either change could let a
  kana name slip through (つる = つ+る, ゆきの ends in の), and zero misses
  outranks keeping the predicate frame readable. The guarantee pins in
  `src/structure/kana.rs` and `tests/structure.rs` lock this in

### Security — the fourth audit, closed fail-closed

Every confirmed finding of the run-4 audit that this code could fix is fixed
here. The guarantees that changed, stated plainly: **a bound value never goes
unsearched, a gate exempts only what mask itself wrote, the structurer's
timeout governs the whole interaction, a config in a checkout is refused
rather than loaded, dictionary writes are runtime-gated, and a cold
build downloads nothing.**

- **a bound value never goes unsearched.** Structure mode binds one-character
  values (a one-kanji noun, a lone digit) but the value gate's `MIN_VALUE_LEN`
  floor never searched for them, so `案案` printed `⟦その他名詞…⟧案` with exit 0.
  The gate now scans with a floor of 1 over the text outside mask's own
  tokens — token interiors are blanked from the *tracked* ranges `mask_with`
  records, so a suffix digit cannot fire the gate on mask's own pseudonym and
  a document-supplied `⟦…⟧` cannot hide a surviving value either
- **a gate exempts only what mask wrote.** The kana and noun gates re-derived
  their token regions from the text, so a document that wrapped a name in its
  own `⟦…⟧` exempted that name (`⟦ひかる⟧` printed verbatim, exit 0). The
  regions now come from the run's own tracking, threaded through every
  fixpoint pass
- **a token label never prints a bound value.** A configured label that
  normalizes to a value the run bound (`types = ["ABC"]` with a bound `ABC`)
  printed that value verbatim inside `⟦ABC…⟧`, excused by the gate's
  whole-word rule. The collision now refuses the output
- **the structurer's timeout governs the whole interaction.** The question was
  written with a blocking `write_all` before the deadline existed, and the
  answer was collected with `wait_with_output` after the loop — a structurer
  that never reads stdin hung the run past its timeout, and a grandchild
  holding the stdout pipe kept it alive (or streamed 404 MB into it) with no
  bound. Write and read now happen on helper threads inside one deadline, the
  answer is capped at 64 KiB, and a cap breach refuses at once
- **a project type file is a small regular file or a refusal.** The
  working-directory `mask.types.toml` was read through symlinks with no size
  bound (a link to /dev/zero hung the command at ~1 GB/s). It is now lstat-ed,
  size-capped at 64 KiB, re-judged on the open descriptor and read through a
  cap
- **a config in the working directory is refused, not loaded.** A config an
  agent planted in a checkout chose the dictionary (its `keep` lines leave
  real values visible, invisible to the output gate) and the judge command
  (which receives real values on stdin). The refusal names the migration path:
  `--config <path>` explicitly, or `mask setup` outside the checkout
- **dictionary writes are runtime-gated.** `mask dict add` had no
  `refuse_agent_host` call, leaving the repository hook as the only control on
  a write that can flip a term to `keep` and unmask it in every later run
- **two vault commands never interleave.** `cmd_export`, `cmd_restore` and
  `cmd_setup_vault` now hold the vault's advisory lock across the whole
  read-modify-write, so two concurrent runs can neither rebind a token nor
  drop each other's bindings; a concurrent run refuses with `Busy` after a
  bounded wait. The wiring is verified through the real binary under a
  pseudo-terminal (`tests/vault_pty.rs`), which also drives the first
  export/restore round trip and the restore terminal escaping at CLI level
- **a cold build downloads nothing.** The
  `embed-ipadic` feature made lindera-ipadic's build script fetch the IPADIC
  tarball from Lindera.dev on every cold structure build, MD5-checked only — against the
  documented no-network promise. The dictionary is now vendored as compiled
  files under `packaging/vendor/ipadic/` (sha256-pinned, verified by a test
  over the embedded bytes), both lindera crates are pinned to `=6.2.0`, and a
  cold `--offline --locked` build was verified to succeed and mask correctly
- **the audit report matches the masking.** `detect` subtracted keep windows
  before the merge while `explain` subtracted after, so `mask check --explain`
  reported spans that were not masked and omitted spans that were; both now
  share one `accepted` function
- **overlapping suspect spans never panic.** Stacked honorifics (`丼丼君様`)
  handed overlapping spans to the replacement slicing and aborted the process
  with exit 101; the suspect extension re-runs the overlap merge, and
  `apply_replacements` merges overlaps into their union as defense in depth
- **the judge's answer is read only where it is claimed.** Three
  claiming-looking positions (the word after a separator on any line, a
  quoted or bulleted line, the first ASCII run mid-line) read `Reject` before
  the line naming the actual verdict, dropping the span and printing the real
  value with exit 0. Verdicts are read only from a verdict label, a line
  opening with the word, or a JSON member — and conflicting claims fail closed
  to ambiguous
- **the export destination is the path that is written.** Validation judged a
  lexically normalized spelling while the kernel resolved symlinks before
  `..`, so `link/../out` could land the working copy inside the source tree
  and overwrite originals with no `--force`. A `..` component is refused
  outright and the destination controls re-run against the kernel-resolved
  root; every written name is re-checked against the final bindings before
  the report goes out
- **export temp files are private from creation.** The mode-600 contract was
  enforced only after write+fsync, leaving a group/other-readable window over
  the bytes; the mode is now set on the creation handle, and a destination
  directory this run creates is placed at 0700
- **the agent-host gate survives re-parenting.** Orphaning a command onto a
  subreaper (`setsid -f` → `systemd --user`) made the ancestry walk report
  `Proven`; a re-parented link (a parent that started after its child, or a
  chain reaching init with no terminal session in it) is now `Unproven`, and a
  surviving terminal never vouches for a reset chain
- **restore prints text, not terminal commands.** The restored text and the
  repair warnings (which embed raw fragments of the agent-editable file) now
  pass through `terminal::escape` like the other document-text sinks; the
  `-o` file write stays byte-exact
- **the top-level `--allow-agent-host` governs restore too.** The flag's help
  said "export/restore", but the dispatch read only the subcommand's own flag,
  so `mask --allow-agent-host restore …` refused while
  `mask restore … --allow-agent-host` worked. The top-level flag now
  propagates, pinned end to end under a pty (`tests/vault_pty.rs`)
- **dictionary detection shares the crate's NFKC identity.** A half-width
  katakana or full-width ASCII rendering of a registered term was matched
  byte-literally and printed unmasked with exit 0; the dictionary now folds
  text and terms the same way binding and the gate do

### New — the dictionary's other direction: `keep`

`dictionary.tsv` used to answer one question: mask this. A term typed `keep`
answers the other: this one is **not** sensitive — a product name, a public role
title, a word the built-in detector keeps reading as a person. The operator
writes it, the masker obeys it.

- **One file, two directions.** `<term>\tkeep` is the second column's reserved
  word; no entity type can shadow it, and an entity type is still parsed exactly
  as before. `mask dict add <term> --type keep` writes it, `mask dict list` shows
  it, `mask dict check` accepts it
- **A keep subtracts; it does not vote.** `detect`/`explain` drop an entity only
  when its span is **entirely inside** a kept window, so keeping `山田` still
  masks `太郎` in `山田太郎`. Partial overlap stays masked — over-masking is this
  project's failure direction
- **`mask structure` obeys the same decision.** A kept noun survives the
  all-noun mask and the union layer's additions are subtracted after the union,
  so one claim governs every layer; the noun and kana gates stop refusing a kept
  term (their fixpoint re-locates the windows on the masked text each pass), and
  the registration gate no longer reports a keep entry as a leaked term
- **A reload can flip it.** Changing a line from `person` to `keep` counts as an
  update in the additive merge, and back again likewise, so a live table cannot
  use a keep to quietly erase coverage

### New — `mask structure`, a second question to ask

The detector answers "is this PII?", an open set, so its recall can never be
finished. `mask structure` inverts the question: mask **every noun** and keep the
predicate frame. "Is this a noun?" is closed, so the judgement moves to part of
speech and the output can be re-checked by machine.

- **In the default build, not behind a flag**: structure mode compiles into
  every default build (`--no-default-features` removes it) and uses a pure-Rust
  segmenter (Lindera + IPADIC). Builds from this repository embed the vendored
  dictionary (`packaging/vendor/ipadic/`, sha256-pinned) — no model download,
  no network, no runtime; the crates.io package excludes `packaging/`, so it
  loads the directory named by `MASK_STRUCTURE_DICTIONARY` and refuses when
  that is unset. A `--no-default-features` build answers
  `error: this build has no structure mode` and exits 1 rather than masking
  less; `--features structure` is kept for compatibility
- **Kept on purpose**: predicates and their noun stems (`退院` `解雇` `確認`),
  demonstratives, suffixes and non-independent nouns (`さん` `こと`), and
  adverbs-as-nouns (`来週`). A place suffix now joins the name it belongs to, so
  `東京都港区` is one token instead of `⟦場所…⟧都⟦場所…⟧区`
- **Masked**: proper nouns (`人名` `組織` `場所` `その他名詞`), common nouns
  (`その他名詞`) and numbers (`数`). An unknown label lands on `その他名詞`
- **Two gates, both fail-closed**: the output gate, and a **noun gate** that
  re-segments the output and refuses the run (line and label, exit 1) when a
  maskable noun survived; masking can change a neighbour's part of speech, so the
  gate settles as a fixpoint of at most four passes
- **One-way**: the table lives in the process. There is no vault entry and
  nothing to restore
- **`[structure] command`** is an optional second opinion (text on stdin, one JSON
  object on stdout, stderr ignored, no shell, a timeout that kills the child). The
  two layers are unioned, so a span is masked if either names it; configured but
  not answering is an error, not a fallback
- **`[structure] types` / `coarsen`** extend or coarsen the closed label list, and
  a project-local `mask.types.toml` may add and coarsen only. Environment
  overrides: `MASK_STRUCTURE_COMMAND`, `MASK_STRUCTURE_TIMEOUT_SECONDS`
- **The dictionary now reaches `mask structure`.** A registered term is masked
  whatever its part of speech — the dictionary is an exact rule, so it outranks
  every keep decision of the mode (`退院` registered as a person is masked inside
  `退院した`). A **registration gate** refuses the output (line and label, exit 1)
  when a registered term survives, exact or NFKC-normalised, per line
- **The honourific anchor.** A kana name the tagger split into kept classes
  (`の`+`の`+`か`+`ちゃん`) is folded into one `人名` span, so `ののかちゃん` is
  masked by the tokenizer alone. `山田太郎さん` is untouched — the `さん` stays
  outside, as pinned
- **The projection and the frame gate.** A model answer is a surface, not a span:
  answers are projected onto the segmentation (cut at predicates and symbols, a
  predicate-heading stem kept for the frame, two independent nouns joined by a
  particle split into a list rather than merged, a noun-less answer masked raw).
  A **frame gate** re-checks that no refined span carries predicate bytes and
  refuses a run where it does — a projection bug, reported as one
- **The kana gate.** A character-level rule that does not consult the tagger: a
  maximal hiragana run survives only if it decomposes completely into a closed
  function-word list. `来たのか` stays, `ののかちゃん` and `まあちゃん` do not. The
  kana strings that *are* only function words (`ののか`) are grammar as well as
  names; the complete set is enumerated and pinned by `tests/structure_kana.rs`
  instead of guessed at
- **Structurer recall knobs**: `[structure] verify_pass` asks a second time for
  what the first answer missed and unions the two (off by default — two calls,
  two chances to refuse); a malformed answer is re-asked once; a surface the model
  re-rendered is located by NFKC, then by a bi-gram window search; and
  `mask structure --calibrate` measures this installation's model on synthetic
  kana names the rules cannot catch, numbers only, writing nothing
- `tests/structure.rs` pins both builds, the union layer, the registration and
  kana gates, and the rule families end to end; CI runs structure mode in the
  default smoke and pins the opt-out refusal in a `--no-default-features` job

### Fixed

- **a partially detected key-shaped run no longer leaks its rest.** The
  suspicion layer skipped a candidate on *any* overlap with a detected entity,
  so a phone rule matching only the digit tail of a longer key left the
  alphabetic prefix unmasked and unreported. A candidate is now skipped only
  when a detected entity fully covers it; a partial overlap is flagged and
  masked as a whole (`src/detect/suspect.rs`, `tests/detect_context.rs`)
- **the local judge command's timeout covers the whole interaction.** One
  deadline now spans spawning the judge, writing the prompt to its stdin (on a
  helper thread, so a judge that never reads cannot block past it) and
  collecting its stdout (on a reader thread, capped at 64 KiB; a cap breach
  kills the child at once). Every failure stays `ambiguous` — fail-closed
  (`src/judge/command.rs`)
- **`mask update`'s version probe is bounded.** `version_of` runs `--version`
  under a 2 s deadline with a 4 KiB output cap, so a stale, hanging or flooding
  `mask` earlier on `PATH` reads as "unknown" instead of hanging the update or
  growing memory (`src/cli.rs`)
- **help and README match the behavior.** `--config`'s help no longer names
  `./mask.toml` as a default (a working-directory config is refused), and the
  quick-mask examples no longer attach `--force`/`--stdout` to stdin — those
  flags are file-only and exit 2 on text or stdin (`src/cli.rs`, `README.md`)

## 2.0.0 — 2026-12-09

`mask` is no longer a gateway. It is a CLI that turns sensitive data into data
you can use, keeps the way back in a vault, and gets out of the way. The purpose
— real values never reach the model — is unchanged; the relay was the means, and
the means is gone.

### Breaking — the relay is removed

- **`mask serve` is gone**, with both proxy entrances (OpenAI and Anthropic
  compatible). There is no server to start, no port to bind, no upstream key to
  hold. Naming a removed subcommand answers "removed in 2.0" instead of masking
  the word
- **`mask chat`, `mask status` and `mask session` are gone.** There is no
  upstream to talk to and no running process to inspect; `mask check --explain`
  shows what a run would mask, and the stderr report is the only indicator
  surface
- **`/admin/export`, `/admin/import`, the operator token, the handoff envelope,
  the passthrough allowlist, the image `pass` mode and the leak gate** are all
  removed with the gateway. The envelope cryptography survives as
  `mask::sealed` (`box_seal` / `box_open`) and the vault is built on it
- **`mask setup` is smaller**: it writes the config and the dictionary, and
  `--vault` creates the vault. `--print-env`, the upstream key prompt, the client
  token and `--upstream` are gone — there is nothing to point a harness at
- **Configuration**: `[server]`, `[upstream]` and `[gateway]` are refused by name
  when a 1.x file is loaded, so an old posture cannot look like a current one.
  `session.scope = "request"` is refused too: one CLI process is one command, and
  there is no request boundary to reset a table at. `gateway.ocr_models` becomes
  `[mask] ocr_models`
- **Environment variables removed**: `MASK_SERVER_*`, `MASK_UPSTREAM_*`,
  `MASK_GATEWAY_*`, `MASK_LEAK_GATE`, `MASK_HANDOFF_*`, `MASK_ADMIN_*`,
  `MASK_AGENT_HOST_GUARD`, `MASK_ALLOW_AGENT_HOST`, `MASK_STATUS_PUBLIC`.
  `--allow-agent-host` remains the (flag-only) way past the agent guard
- **A configured dictionary that cannot be read is an error**, not an empty
  dictionary: running without the operator's terms would silently mask less

### The output gate replaces the leak gate

The outbound gate answered "does this request still carry a real value?".
Nothing leaves over HTTP any more, so the same control moved to the other end:

- every byte mask writes — a quick-masked file, `mask check` / `mask audit`
  stdout, each file of an export — is re-read NFKC-normalized and whole-word
  against every value the session bound. A hit means masking left a real value
  somewhere: the output is not written, the export stops, and the command exits 1
- the report is a line number and a sha256 prefix. Never the value
- there is no `warn` mode and no flag to add one

### New — a local correctness judge

- **`[judge]` asks a local AI about the candidates no rule could settle**: a
  lexicon surname in a name position, a run of kanji before an honorific, a
  key-shaped string. Rules and dictionary hits bypass it — they are settled
- two ways to ask: an **OpenAI-compatible endpoint** on this machine (`endpoint`,
  `model`) or **any local CLI** (`command`: candidate on stdin, one verdict on
  stdout). The endpoint is refused at config-load time unless it is loopback,
  because candidates carry real values; `allow_remote = true` is the recorded
  human exception
- verdicts are `confirm` / `reject` / `ambiguous`. A timeout, a crash or an
  unparseable answer is `ambiguous`, which masks — a silent "reject" is the one
  outcome that must never happen by accident
- **interactive confirmation** for the ambiguous ones, on the terminal only:
  `[y] mask`, `[n] skip`, `[a] always mask this value for the rest of the run`,
  `[d] register the term` (the same validation as `mask dict add`). Without a
  terminal — a pipe, CI, `--yes` / `--no-interactive` — nothing is asked and the
  candidate is masked
- with no judge configured, everything ambiguous is masked and reported: that is
  a supported way to run, and the conservative layer is the reason it stays safe
- `mask setup --check` probes the judge once with a synthetic candidate

### New — a source layer for the conservative spans

- `Source::Suspect` marks the spans the conservative layer proposes, so the judge
  can tell "a rule found this" from "nothing found this, so we guessed". Ordering
  of span ties is unchanged for the deterministic layers: rule > dictionary >
  lexicon > suspect

### Unchanged on purpose

- vault format, dictionary format and the canary corpus: an existing environment
  keeps working with no migration
- the one-way quick mask (its table dies with the process), the atomic
  owner-only writes, and the vault's sealed table, attempt lockout and short
  unlock window

### Security — the second audit, closed fail-closed

Every finding of the 2.0 audit that was confirmed in this code is fixed here.
The guarantee that changed, stated plainly: **mask now reads the file names it
writes, bounds the work a sealed file may ask for, escapes what it prints to a
terminal, and refuses a shell whose origin it cannot prove.**

- **the output gate reads file names too.** `mask 山田太郎.md` used to write
  `山田太郎_masked.md` and exit 0, and an exported working copy kept the source
  name verbatim: the one artefact still carrying a real value was the name. Both
  writers now gate the components they create, without the whole-word excuse, and
  the report names no file (a hash and a placeholder only)
- **a number re-mentioned with one more digit is still one number.** The detector
  discarded a match whose right neighbour was a digit instead of extending over
  the run, and the gate then excused it as part of a longer word, so a bound
  phone or account number was printed in cleartext with exit 0
- **a sealed file cannot choose its own work.** The container's KDF cost is paid
  before the tag is verified and argon2 accepts up to ~4 TiB: `memlimit` is now
  capped at 1 GiB and `opslimit` at 8, the container is size-capped before it is
  decoded, and a container refused on its size, cost or shape spends the same
  attempt budget as a wrong passphrase (it used to be a free, repeatable retry)
- **the prompt prints text, not terminal commands.** The confirmation prompt and
  `check --explain` wrote document bytes straight to the tty, so a document could
  redraw the question (and set the clipboard over OSC 52) while the human's `[n]`
  was bound to the value behind the redraw. Every C0/C1 byte is escaped now
- **the echo-suppression helper is pinned.** `stty` was resolved through `PATH`,
  so a directory the operator's environment puts first could hold a program that
  ran as them, held the terminal and read the passphrase typed next. It is now
  `/bin/stty` or `/usr/bin/stty`, only when no unprivileged account can write it,
  and a host where echo cannot be turned off is refused instead of displaying the
  passphrase
- **an unproven origin is not a human.** The ancestry walk collapsed "could not
  look" into "no agent": a double fork (`setsid -f`), an unreadable `/proc`, a
  repeated pid, a build without `/proc`, and a chain deeper than the old 12-step
  budget all read as the operator. It now has three outcomes, walks until init or
  a repeat, and an unproven origin is refused unless the process still holds a
  controlling terminal
- **the dictionary and vault writers create their temp file exclusively** under a
  random name with the mode on the handle (and a 0700 vault directory), refuse a
  symlinked dictionary instead of silently replacing it, and remove the temp on
  every error path. The vault's failed-attempt counter is a write that is now
  checked: a counter that cannot be persisted is a refusal, not a free guess
- **a judge's answer is read where the verdict is stated**, not as the earliest
  keyword in the prose: "this is not a reject case … Verdict: confirm" used to
  read as `reject` and unmask the value
- **the agent guard cannot be edited by the agent.** Its own program, the Vibe
  hook configuration and the Claude Code deny list are refused as write targets,
  and the `mask` rules are judged after shell-quote removal
  (`mask 'dict' list` ran the refused command and used to be allowed) with every
  subcommand but `check` and `audit` refused
- **the plugin guard cannot be disarmed from the directory it watches.**
  `mask-guard` read its policy — `on_violation`, `scan_prompt`, `mask_binary` —
  from `$PLUGIN_DATA` as well as from the plugin, so a file in the directory the
  agent works in could silence the tripwire or point the scanner at a program
  that answers "clean"; the enforcement keys are now read from the plugin's own
  copy only, and a scanner that is not there is a refusal. The tools it watches
  now include `process_write`, `bash_stdin` and `run_typescript`, whose command
  arrives on stdin under `input`/`stdin`/`code`: a `mask restore` typed into a
  shell that was already running was judged by nothing

### Verification

- `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test` are green,
  with and without `--features ocr`
- the gateway-era suites (`tests/gateway.rs`, `tests/agent_entry.rs`,
  `tests/indicators.rs`, `tests/sharing.rs`, the admin half of
  `tests/session.rs`) are replaced by: the output-gate tests in `tests/cli.rs`
  and `tests/export.rs`, the export-path image tests in `tests/image_gate.rs`,
  the vault/setup half of `tests/guard.rs`, and unit tests for the judge, the
  confirmation prompt and `src/sealed.rs`
- the canary corpus, the dictionary-priority tests, the vault round trip and the
  export exclusions still pass unchanged

## 1.1.1 — 2026-12-09

1.1.0 was published before the first security audit finished, and a crates.io
version cannot be replaced, so the audit's fixes and the Windows build fixes are
re-cut here, unchanged in behaviour and content.

### Portability

- **The Windows build is warning-free again.** The terminal-echo guards exist
  only where `/dev/tty` and `stty` do, so they are `cfg(unix)` types instead of
  dead code elsewhere, and the passphrase prompt has one definition per platform
  rather than a `return` inside a `cfg` block. Behaviour on Windows is unchanged:
  the passphrase is read from stdin, echo on, and the README says so

### Security — every finding of the first audit, closed fail-closed

A full source audit (run `run-1`, profile `standard`, at the commit this release
was cut from) produced 14 confirmed findings: one high, eight medium, five low.
All fourteen are closed here, each with a regression test. Every fix refuses
rather than forwards; where a choice was between availability and strictness,
this release picks strictness.

- **The agent guard reads the paths it is given.** The pre-tool hook chose which
  payload keys to inspect from the tool *name*, so a read tool was judged on
  nothing and the operator-file rule never fired for a read. The keys now come
  from the payload, and camel-case and stdin spellings are covered; an
  unreadable payload is a refusal, not a pass
- **The review exemption covers only the operator-file rule.** A line that merely
  mentioned a repository path — an output redirect did — switched off the
  gateway, dictionary, admin, guard-switch and process-memory rules. Those now
  fire regardless of what else the line names
- **`mask-guard` parses wrapper prefixes.** `timeout 30 mask …`, `env -i mask …`
  and eight other wrapped forms were allowed because the wrapper's own option was
  taken for the executable. Wrappers (now including `timeout`, `xargs`, `exec`),
  their options and values, `bash -c` / `sh -lc` command strings and a nesting
  bound are handled; the duration branch that could never run is gone
- **Content the detector cannot read is not sent.** An `input_audio`, `file` or
  later part type on the OpenAI entrance reached the provider unmasked and
  outside the image policy. It is dropped now, and logged by JSON kind only, so
  neither the bytes nor the client's own type string reaches the log
- **The leak gate reads every scalar.** A bound value carried as a JSON number or
  boolean (`"account_number": 7654321`) left untouched, because the gate walked
  strings only and the masking layer rewrites only the fields it knows. Numbers
  and booleans are compared as metadata, so `max_tokens` and `temperature` do not
  become false positives
- **Restore logs carry no values.** The re-mention warning printed the raw value
  into the gateway log, bypassing the operator-token gate that guards the same
  values elsewhere. It names the token, the entity kind, the occurrence delta and
  the leak gate's hash prefix; the value stays in the restored output
- **`/healthz` is liveness only.** It answered the upstream endpoint and the
  session scope to an unauthenticated caller. Those fields now need the gateway
  token or `gateway.status_public`, exactly like `/status`
- **The operator header terminates at the gateway.** It was missing from the
  outbound header denylist, so a client-supplied value crossed to the provider on
  all three entrances. It is in the list now, by constant reference, which also
  strips a spoofed copy out of upstream responses
- **A wrong passphrase never re-keys the vault.** The re-prompt path sealed the
  merged table under a passphrase it never verified, silently replacing the only
  copy and losing every working copy that depended on it. `Vault::save` opens the
  stored table with the candidate first and leaves it untouched on failure.
  Consequence: a typo at a long export's re-prompt fails that export, with the
  vault unchanged, instead of overwriting it
- **The lockout is one budget per vault.** A wrong guess against a sealed
  original reset the table's counter, so the ten-attempt bound never held. Every
  failed open now spends the same budget, and the counter no longer reveals which
  file was tried
- **The image budget holds before the allocation.** The 25 MP cap ran after the
  frame was allocated and inflated — 288 MB touched from a 1.4 MB PNG. Both
  decoders read the header first, and the JPEG decoder's limits come from the
  same budget
- **`restore -o` plants nothing.** The restored plaintext was written through a
  predictable temp name, so a planted symlink redirected it and a planted `0666`
  file voided the requested mode. The temp file is created exclusively under an
  unguessable suffix, the mode is applied and verified on that handle, and the
  rename is still the commit point
- **Exports allocate ids against the vault.** A second export could hand a bound
  token to a different person, and `restore` then emitted the wrong person's real
  value with success reported. Existing bindings are imported before masking, and
  a remaining clash fails the run instead of keeping the older value. Consequence:
  an export that exhausts the id space now fails and says so, rather than
  mis-binding silently
- **`--force` does not follow a symlink below the destination.** A symlinked
  subdirectory inside an existing destination let the export create and replace
  files outside it. Any symlink below the destination root is refused

## 1.1.0 — 2026-12-08

Setting up, masking a file, and finding out why `mask --version` never changes
were all shell work the tool made you do by hand. Three commands now do it —
and the one that writes the upstream key is guarded like `mask serve`, because
it edits the file that holds it.

- `mask setup` writes the config and the dictionary once: `~/.config/mask/`
  (mode 600, atomic temp+rename), or wherever `--config`/`$MASK_CONFIG`/a
  `./mask.toml` already points. Existing files are left alone (re-running is
  safe); `--force` regenerates the config and carries the existing upstream key
  and `gateway.token` over, so regenerating never loses a secret
- The two upstream values are asked for **on the operator's terminal**: the base
  URL with a default, the key with echo off, read from `/dev/tty` rather than
  stdin so it cannot travel through a pipe, an argument list, `ps`, shell
  history or a log. If echo cannot be turned off (`stty` unavailable) the read
  is refused instead of echoing a key; with no terminal at all (a pipe, CI,
  Windows) the scaffold is written with an empty key and says how to add one.
  `--no-prompt` is that path, stated. `gateway.token` is 32 CSPRNG bytes, base64,
  printed once for clients
- Setup and the doctor both end with a **demonstration**: the detector the
  gateway runs is applied to a fixed sample and the masked result is printed
  (`masking works — …`), with no network, no upstream key and no running
  gateway. A sample that comes back unmasked is a failure, not a warning
- `mask setup --check` is the doctor: parses the file, then reports mode, URL
  shape, set/unset of the key and token, dictionary counts and skipped lines,
  the masking canary, image policy, the agent guard, the admin channel, the leak
  gate, and whether `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` are set —
  set/unset only, never a URL (a proxy URL can carry credentials). No value is
  ever printed, the same discipline as `/status`. `--check` and `--print-env`
  are mutually exclusive rather than one silently winning. `--print-env` puts
  the harness export lines on stdout and the panel on stderr — and answers for an
  existing config too, without `--force` and without rewriting it
- `mask setup` refuses an AI agent's shell exactly like `mask serve`, with the
  same `--allow-agent-host`/`MASK_ALLOW_AGENT_HOST` override: it writes the file
  the upstream key goes into. It never starts the gateway and never edits a
  harness
- Quick mask: `mask notes.md` writes `notes_masked.md` next to the original
  (never over it, and never over the original), with entity counts and
  likely-miss line numbers on stderr; `--force` replaces an existing output,
  `--stdout` prints instead. `mask '090-…'` and `mask < notes.md` behave like
  `mask check`. A first argument that names a subcommand is still the
  subcommand — `mask ./check` masks a file called `check`
- Quick mask says what it did when it had to guess: an argument that names no
  file is masked as text **and reported** (`no such file …`), so a typo'd path
  never passes for a masked file, and `--text` states the intent. `--force` /
  `--stdout` on text is a usage error instead of being ignored, and `--strict`
  exits 1 on a likely miss — the same gate `mask audit --strict` gives a docs CI.
  Quick mask is one-way by design and says so: the mapping table dies with the
  process, which is why the output needs no table on disk and leaves none behind
- Both READMEs carry one **CLI contract table** — stdout, stderr and exit 0/1/2
  per command — and `tests/cli.rs` pins it cell by cell
- `mask update` answers "is this binary the newest one, and which `mask` wins on
  PATH?": it lists every copy on `PATH` with the version each reports (a 1.0.0
  in `~/.local/bin` shadowing a freshly installed 1.0.1 is the reproduced
  failure), then asks crates.io for the newest published version with the
  User-Agent its policy asks for. `--json` is
  `{"installed","latest","up_to_date",…}`; `--offline` skips the lookup. Exit 1
  when something needs doing, and an unreachable crates.io is reported as
  "could not be queried" with `up_to_date: null` — never as "up to date".
  Self-update is deliberately not implemented
- `scripts/version-check.sh` (plus a CI job) fails when `Cargo.toml` and the
  newest released `CHANGELOG.md` heading disagree — the other direction from
  release.yml, which already refuses a tag that disagrees with the manifest
- `GatewayConfig::from_env()` and `GatewayConfig::resolve_path()` are public so
  `setup` can answer before a config exists

Images are the one content channel the text detector cannot read, and the two
entrances disagreed about them: the Anthropic entrance dropped image blocks,
the OpenAI entrance forwarded `image_url` parts unexamined — pixels with real
names could reach the model. Both entrances now share one image policy.

**Breaking (fail-closed):** `image_url` parts are no longer forwarded by
default on the OpenAI entrance. The default is `drop` for both entrances: an
image part is replaced by a neutral note so the model knows an image existed.
Set `gateway.images = "ocr"` (with a build carrying the new `ocr` feature and
its model files) to examine images, or `"pass"` to restore unexamined
forwarding explicitly.

- `gateway.images = "drop" | "ocr" | "pass"` with `drop` as the default; the
  active mode is a posture fact in `/status` and a startup log line
- New opt-in Cargo feature `ocr`: pure-Rust ONNX inference (tract) with
  PP-OCRv4 models (det + japan rec, Apache-2.0). An image's text is OCR'd and
  run through the same detector as any other text; if it flags an entity the
  pixels never leave — the model receives the masked OCR text instead.
  Unreadable, oversized (25 MP / 32 MiB) or text-free images fail closed to
  drop. URL-sourced images are never fetched (SSRF) and always dropped
- Models are opt-in data files (like `dictionary.tsv`): place `det.onnx`,
  `rec.onnx`, `japan_dict.txt` in a directory and point `gateway.ocr_models`
  at it (or use `ocr-models/` next to the binary, or
  `~/.config/mask/ocr-models/`)
- `X-Mask-Images: seen=N; passed=N; replaced=N; dropped=N` on responses that
  carried images; four new `/status` counters (`images_*`). Counts only — no
  image content, recognized text or reasons are ever logged
- A build without the `ocr` feature refuses `gateway.images = "ocr"` at
  startup instead of silently forwarding

Widening `gateway.passthrough_allowlist` is the one setting that forwards a
request without passing the masking layer, so it is now reported instead of
being only a line in a config file.

- A startup WARN names the paths beyond the shipped default (`/v1/models`), and
  `/status` carries `posture.passthrough_widened` plus
  `posture.passthrough_allowlist`, so a panel or a dashboard reads the same fact
- The status panel shows an amber `unmasked paths` lamp, and a new
  `passthrough_forwards` counter reports how often a request actually bypassed
  masking
- Responses served from a passthrough route carry `X-Mask-Unmasked: true`:
  `X-Mask-Masked: 0` ("nothing to mask") was confusable with "masking never ran"
- README (both languages) and SECURITY.md state what a second client, model or
  provider on one gateway costs — one upstream, one mapping table, one id pool
  and one leak-gate target set per process, while the masking itself does not
  depend on who the upstream is

### The vault workflow — the boundary that needs no gateway

The gateway masks the conversation. It does not cover the file an agent reads,
the copy on disk, or the egress that never touches the model. A CLI-only
boundary does: the working directory holds pseudonyms, and the way back is an
encrypted vault only a human's terminal can open. The gateway stays, as a
recorded posture choice, for anyone who wants conversation-level automation.

- `mask setup --vault` creates the vault (`$XDG_CONFIG_HOME/mask/vault/`, mode
  600): argon2id (256 MiB per attempt) + XSalsa20-Poly1305, the same
  cryptography as the handoff envelope, with the opposite lifetime. It never
  overwrites an existing vault. `--import DIR` seals the originals in as a copy
  — nothing is deleted, and the plaintext stays where it is
- `mask RAW/ WORK/` exports a cp-shaped masked working copy. Fail-closed per
  file type: UTF-8 text is masked; images are excluded (with the `ocr` feature
  their text is extracted and masked, and the pixels are never copied); other
  binaries and symlinks are excluded and counted, `--copy-unknown` being the
  recorded human override. The destination must be new or empty unless
  `--force`, the source is never modified, and the report carries counts,
  relative paths and likely-miss line numbers — never a value
- `mask restore FILE` resolves the pseudonyms, `--original PATH` unseals one
  imported original. Ten wrong passphrases lock the vault; `attempts.json` is
  removed by hand, not by a command. A lost passphrase loses the vault: no
  recovery code, because a recovery path is a second key
- The passphrase is typed on a terminal only — no flag, environment variable or
  file form — and `setup --vault`, the export and `restore` run the same agent
  host guard as `mask serve`, so an agent's shell cannot reach the mapping table
- `mask check --json` prints one counts-only JSON line on stderr (stdout stays
  the masked text): the contract the guard parses
- `harness/mask-guard/` is a Vibe plugin that is the last net: a `pre_agent`
  tripwire scans the message with `mask check --json` and either halts it
  (`on_violation = "halt"`, the default) or sends its masked text instead
  (`"deny"`); `pre_tool` refuses every `mask` command except `check`/`audit`;
  a resumed or forked session is re-scanned (counts only) because its markers
  belong to a session id that no longer exists. Hooks are `strict = true`, so a
  guard that cannot run denies instead of waving the call through

### The conservative layer, the vault's relock, and a guard that counts

The design's remaining open items, finished before this release.

- **The shell entrance and the export mask what they cannot vouch for.** A 2–4
  kanji run left bare before an honorific, and a string too random to be prose
  (32+ characters mixing letters with digits, at least a dozen distinct
  characters), leave as `⟦人名…⟧` / `⟦秘密…⟧` instead of only being reported.
  Over-masking is the chosen failure direction, and it stays visible: the counts
  are in the report, `--strict` exits 1 on it, and `mask restore` resolves it
  like any other token. `mask audit` still reports only; the gateway keeps the
  detector's own output, because there a needless pseudonym costs the model's
  understanding and the leak gate is the fail-closed layer
- New entity type `secret` (`⟦秘密7⟧`; dictionary and config name `secret`)
- **The vault relocks.** The passphrase lives in a zeroizing holder for a
  60-second window (`DEFAULT_UNLOCK_TTL_SECONDS`) and is refused once it closes
  with "type the passphrase again". The entrances call `relock` when the command
  finishes, and a long export re-prompts instead of losing a working copy that is
  already written
- **`mask-guard` counts what it refuses.** `stats.json` beside the session
  markers carries `halted_prompts`, `auto_masked_prompts`, `denied_commands`,
  `resumed_scans`, `entities` and `suspicions` — counts only, never a value — so
  alarm fatigue is measurable rather than suspected. `metrics = false` in
  `policy.toml` turns the recording off

## 1.0.1 — 2026-12-05

The crate is on crates.io: `cargo install mask-gateway` installs a `mask`
executable. crates.io's `mask` belongs to another project, so the package
carries the suffix; nothing about the tool's behaviour changed in this release.

- The published crate is the code: the website, the release tooling and the
  agent-harness settings are excluded from the tarball, so the crate page lists
  what `cargo install` actually builds rather than a copy of the repository
- The README's links are absolute, so the license, the security policy and the
  Japanese README resolve on crates.io too — crates.io resolves a relative link
  against the crate's own directory and answers 404
- Two rustdoc warnings are gone (`--config <path>` in the gateway config docs, a
  `stoplist.txt` intra-doc link), so docs.rs builds without noise
- The release refuses to publish when the tag and `Cargo.toml` disagree: the
  `.deb` is named from the tag, the crate from the manifest, and a crates.io
  version cannot be taken back
- The declared minimum Rust is 1.88, not 1.82. The tree resolves to edition-2024
  crates (`idna_adapter`, the ICU 2.4 family behind it), and a Cargo older than
  1.85 cannot even parse their manifests — `cargo install` on 1.82 stopped with
  `feature edition2024 is required` instead of naming the real floor

## 1.0.0 — 2026-12-02

First public release. The Rust rewrite ships as a single native binary for
Windows, macOS and Linux.

### Install without a toolchain

- A Debian package, `mask_<version>_<arch>.deb` (`amd64`, `arm64`), built by
  `packaging/debian/build-deb.sh` and attached to every release:
  `sudo apt install ./mask_amd64.deb`. It ships the binary, `man mask` and
  `/usr/share/doc/mask/`, and deliberately ships **no service and no `/etc`
  configuration** — starting the gateway stays a human's act, done from a
  terminal the operator token can be printed to, and the config holds the
  upstream key, so it stays in `~/.config/mask/mask.toml` at mode 600
- The package's `Depends` is derived, not asserted: `build-deb.sh` reads the
  versioned symbols the binary imports and declares `libc6 (>= …)` from that, so
  an older distribution refuses the package instead of installing a binary that
  cannot start. Releases build it inside `debian:12` for the same reason
- The `.deb` is reproducible: `dpkg-deb` clamps the payload timestamps to
  `SOURCE_DATE_EPOCH`, and the build defaults that to the commit's own time, so a
  released package can be rebuilt byte-for-byte from its tag
- `curl -fsSL https://mask.branchead.com/install.sh | sh` installs the binary for
  the current machine after checking it against the release's `SHA256SUMS`, and
  fails closed when the sums are missing or do not match (`--no-verify` is the
  deliberate override, and it says so). It writes no config, starts nothing,
  reads no key; `--uninstall` removes the binary and leaves your config and
  dictionary alone. The script served from the site is the one in `scripts/`,
  copied at deploy time, not a second copy
- Every release publishes `SHA256SUMS` over all its assets, plus stable
  `mask_amd64.deb` / `mask_arm64.deb` aliases so
  `/releases/latest/download/…` survives a version bump
- `scripts/install-test.sh` (run in CI) builds the package, checks its metadata
  and payload against what the README promises, unpacks it, installs it with
  `dpkg -i` on a throwaway runner, and drives `install.sh` against a `file://`
  mirror — including the cases that must fail

### The gateway stays in a human's hands

- `mask serve` refuses to start when the environment says an AI agent owns the
  shell (`VIBE_SESSION`, `CLAUDECODE`, `CODEX_SANDBOX`, `CURSOR_AGENT`,
  `GEMINI_CLI`, `COPILOT_AGENT`, `OPENCODE_SESSION`, `AIDER_SESSION`), or when an
  ancestor process is one (`/proc` walk on Linux, so clearing a marker variable
  does not get around it). `--allow-agent-host` / `MASK_ALLOW_AGENT_HOST=1` is
  the explicit override, and `gateway.agent_host_guard = false` records the
  decision in the config
- `/admin/export` and `/admin/import` now also require `x-mask-admin`: a token
  minted at startup and printed **only** to the gateway's controlling terminal.
  It is never written to disk, never logged, and never appears in `/status`. A
  gateway with no terminal (systemd unit, CI, a pipe) has no token, so the admin
  channel is closed. Opt out with `gateway.admin_require_human = false`
- Admin requests whose `Host` header is not a loopback *address* are refused,
  with its own code `mask_admin_host`: the name is parsed, so
  `127.0.0.1.evil.example` does not pass, and a request with no `Host` header is
  refused too (DNS rebinding, fail closed)
- The token is minted after the listener binds (a token printed for a gateway
  that never started is a token the human wrote down for nothing), and a
  CSPRNG failure leaves the channel closed instead of aborting the process
- `GatewayConfig`'s `Debug` is hand-written: the upstream key, the gateway token
  and the operator token print as `<set>`, so one careless `debug!(?config)`
  cannot leak them
- `/status` gains `posture.admin_channel` (`human` / `closed` / `off`),
  `posture.agent_host_guard`, and the `admin_gate_refusals` counter — numbers and
  posture only, as before
- Config resolution reaches the operator's directory first: `--config` >
  `$MASK_CONFIG` > `$XDG_CONFIG_HOME/mask/mask.toml` (`~/.config/mask/mask.toml`)
  > `./mask.toml`. A config carrying an upstream key that is readable beyond its
  owner now logs a warning at load
- New `AGENTS.md` (with `CLAUDE.md` importing it) states the contract for coding
  agents, and `scripts/agent-guard.sh` enforces it before a command runs, wired
  through `.vibe/hooks.toml` (Vibe) and `.claude/settings.json` (Claude Code).
  Self-test: `sh scripts/agent-guard.sh --self-test`
- The guard now judges a command by its shape: `mask` is matched as an
  executable in command position, not as a substring of the line. A checkout
  named `mask` followed by `git status` is repo work, not `mask status`, while
  `~/.local/bin/mask status` and `sh -c "mask serve"` are still refused. The
  self-test grows to 50 cases and runs in CI

### Dictionary work without a restart

- New `mask dict add <term> [--type person]`, `mask dict list`, `mask dict check`.
  `add` validates the term, corrects a type in place, keeps comments and line
  endings, and replaces `dictionary.tsv` atomically (temp file + rename).
  `check` reports skipped lines by number only — no value ever appears in the
  report — and exits non-zero so a typo cannot silently shrink recall
- A running gateway re-reads `dictionary.tsv` on each request (one `stat`) and
  merges the file into the live table. The merge is **additive**: additions
  and type changes apply, removals wait for a restart. Reload therefore cannot
  lower coverage mid-session, and registering a missed name no longer costs the
  in-memory mapping table
- New `POST /admin/dictionary/reload` for an explicit check, behind the same
  four admin gates (loopback `Host`, gateway token, loopback client, operator
  token). It answers with counts only: `added`, `updated`, `kept`, `terms`
- `/status` gains the `dictionary_reloads` counter; `mask status` shows live
  reloads next to the dictionary size when there are any
- Tests: `tests/dictionary.rs` pins the file format, the additive merge (a file
  that drops every term removes nothing), the live pickup across a real
  request, deletion of the file not disabling detection, the admin endpoint,
  and the CLI commands

### Seeing your own misses

- New `mask audit [FILES…]` (or stdin): the same detector over whole files, the
  masked text on stdout, a report on stderr. The report counts entities by type
  and lists the line numbers of **likely misses** — an unmasked run of 2–4 kanji
  immediately before an honorific (`鈴木一郎様`), the shape of a personal name the
  lexicon did not know. Values never enter the report, only line numbers, so it
  can be pasted into an issue
- `--strict` exits 1 when a hint exists (a docs CI gate); `--no-output` prints
  the report without the masked text. Names in kana, and names longer than four
  characters, are outside this hint — the report says so in the README
- The canary corpus moved from Rust constants to `tests/corpus/canary.txt`: a
  block format a contributor can extend without writing code. `tests/corpus.rs`
  validates the case structure, requires every built-in entity type, and checks
  that every expected value really occurs in its text

### Native rewrite

- The Python runtime is gone: `mask` is one self-contained executable
  (Windows x86_64, macOS x86_64/aarch64, Linux x86_64/aarch64), built with
  `cargo build --release` and published per release tag
- No interpreter, no virtualenv, no OpenSSL, no cmake. TLS is rustls with
  bundled native roots; crypto is pure Rust (argon2, xsalsa20poly1305)
- NER without a model download: an offline surname lexicon plus a
  given-name extension that stops at honorifics, replacing the spaCy/ja_ginza
  dependency. The lexicon is data (`src/detect/surnames.txt`, 540+ reviewed
  surnames), so expanding it is a one-line change rather than a Rust edit Names that matter in an operation belong in `dictionary.tsv`,
  which still outranks the built-in detector on span ties
- Envelope crypto stays wire-compatible with the previous implementation
  (argon2id + XSalsa20-Poly1305, `nonce‖tag‖ciphertext`), so existing handoff
  tooling keeps working
- New: `gateway.handoff_kdf_opslimit` / `handoff_kdf_memlimit` (and the matching
  `MASK_HANDOFF_KDF_*` environment variables) tune the KDF cost for hosts that
  cannot afford 256 MiB per attempt; unsealing always uses the cost recorded in
  the envelope
- CI is a Linux/macOS/Windows matrix running `cargo fmt --check`,
  `cargo clippy -D warnings` and `cargo test`

### Pseudonymization core

- Detection pipeline: regex rules (phone, email, account, address, card), a TSV
  dictionary, and built-in offline name detection
- Phone rules accept the hyphen that actually arrives — U+FF0D `－` from an IME,
  a spreadsheet or a web form, alongside ASCII `-` and U+2010/U+30FC — and
  E.164 numbers without the leading zero (`+81 90 1234 5678`). Both used to pass
  through unmasked while the README claimed full-width and `+81` support
- Card numbers carry their own type (`⟦カード7⟧`, `card` in the dictionary
  vocabulary) instead of being labelled as a bank account: a card can be
  charged and an account drained, and the token tells the model which
- NFKC normalization so full-width and half-width variants fold onto the same
  entity
- Containment is not unification: `田中` and `田中町` are separate entities with
  separate tokens, and each token restores to its own raw value (a shorter
  value is never restored as a longer one, in either detection order)
- Replacement with opaque, type-tagged tokens (`⟦人名7⟧`) and restoration of the
  response, including fuzzy repair of corrupted tokens
- Session scopes: `global` (stable pseudonyms across a conversation) and
  `request` (a fresh table per request)

### Gateway

- OpenAI-compatible entrance (`/v1/chat/completions`)
- Anthropic-compatible entrance (`/v1/messages`), including `tools` /
  `tool_use` / `tool_result` loops and a correct SSE event sequence for
  `stream: true`
- Streaming restores each text delta as it arrives instead of buffering the
  upstream to completion. A token split across SSE chunks is held in a tail
  buffer until complete; EOF flushes it and emits `finish_reason` /
  `message_stop`
- `tool_calls[*].function.arguments` are restored on both entrances and on both
  the streamed and non-streamed paths; the OpenAI-facing string form is parsed,
  its strings restored and re-serialized, and arguments that are not valid JSON
  are forwarded byte-for-byte with a warning
- Deny-by-default routing: only supported endpoints and
  `gateway.passthrough_allowlist` paths are forwarded; everything else is 403
- A session binds pseudonyms for at most `session.capacity` entities (default
  256). Going over fails that one request with `mask_session_full` (400) and
  sends nothing upstream; a poisoned session lock is recovered, not inherited,
  so the gateway keeps answering
- Pre-flight leak gate: the whole payload and forwarded headers are walked
  before sending; any real value the session has detected discards the request
  (fail-closed)
- Leak-gate matching is whole-word: a value inside a longer word is not a
  re-mention (`田中` in `田中町`, `東京` in `東京都`; titles such as `山田市長`
  still block), ASCII values must match whole tokens, and a two-character value
  is judged in request body text only — keys, headers and metadata fields
  (`model`, `stop`, `metadata`) no longer cause false blocks
- `POST /admin/leak/false-positive` (operator token, loopback) counts a
  leak-gate block a human judged wrong; `leak_false_positives` joins the
  `/status` counters
- Gateway token authentication on both entrances, constant-time comparison
- Leak-gate logs and block responses carry hashed paths (`key#<sha256-prefix>`)
  and value hash prefixes only — never values or raw object keys; the raw-value
  opt-in is the local `mask check --explain`

### Reliability indicators

- Per-request `X-Mask-*` response headers
- `GET /status` posture and counter snapshot, token-protected unless
  `gateway.status_public = true`
- `mask status` CLI panel with lamps

### Encrypted handoff (封筒)

- `/admin/export` and `/admin/import` seal the mapping table with argon2id +
  XSalsa20-Poly1305
- Envelopes expire (default 1 hour), lock after repeated wrong passphrases
  (default 3), and are single-use
- Admin API is loopback-only by default; token-ID collisions are reported as
  conflicts and never overwrite a local binding

### CLI

- `mask check` (detection dry run, no network), `mask chat` (one round trip
  through a running gateway), `mask status`, `mask serve`
- `mask session` shows what the running gateway has masked: each token, its
  occurrence count and a sha256 prefix of the value (`--values` prints the raw
  values to local stdout only). It reads `GET /admin/session`, behind the same
  loopback and operator-token gates as export/import; `--json` is the same
  snapshot for `jq`, and the pool left is the one a full session fails against
- Install docs say out loud that `cargo build` leaves the binary in `target/`,
  and that `cargo install --path . --root "$HOME/.local"` is what makes
  `mask …` work. A first-run table maps every message this tool can print —
  `command not found`, `gateway unreachable`, the agent-shell refusal, a closed
  admin channel — to its cause and its fix: a guard that reads as "broken" to
  the human it protects has failed at its only job

### Website

- `site/index.html`: static, single file, no external requests. The landing page
  is one short page now: what mask does, the three setup steps, what is
  guaranteed, and what is not. No JavaScript, no CDN, no embedded webfont; the
  CSP no longer allows scripts at all (`default-src 'none'`, no `script-src`)
- The live `/status` widget is gone from the published page. A page served over
  https cannot read `http://127.0.0.1` anyway, and the numbers are one command
  away in `mask status` (the `X-Mask-*` headers stay as they were)
- The OGP card is regenerated from `docs/og-card.html`; the previous one still
  advertised "Python 3.12+" and `branchead.com/mask`
- The example in the hero flow and on the OGP card now uses an address instead
  of a phone number. A phone-shaped example invites the reader to ask whose
  number it is; the address is the Imperial Palace's public location
  (`東京都千代田区千代田1-1`), and the figure caption says so
- The footer ends with a `branchead.com` credit line
- Published at <https://mask.branchead.com/> as an assets-only Cloudflare Worker
  on its own subdomain (`wrangler.jsonc`); the site moved off the
  `branchead.com/mask/` path route, so internal links, canonical and OGP URLs are
  root-relative or on the new host

### Tests

- 252 tests across the unit suite and 14 integration binaries, including a
  canary suite asserting that no known PII appears in any byte a mock upstream
  received
- The CLI is tested against a live gateway too: `mask status`, `mask status
  --json`, `mask session`, `mask chat` round trip, and the `--no-color` contract

### Known limitations

- Built-in name detection is lexicon-based: unfamiliar names and rare
  orthographies need a `dictionary.tsv` entry
- Unsupported Anthropic content blocks (images, thinking) are dropped
- Allowlisted paths are forwarded unmasked (the leak gate still applies)
