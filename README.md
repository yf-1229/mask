# mask — a PII pseudonymization CLI

[![CI](https://github.com/yf-1229/mask/actions/workflows/ci.yml/badge.svg)](https://github.com/yf-1229/mask/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-35d0ba.svg)](https://github.com/yf-1229/mask/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-35d0ba.svg)](https://github.com/yf-1229/mask/blob/main/Cargo.toml)
[![Windows · macOS · Linux](https://img.shields.io/badge/native-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-35d0ba.svg)](#install)

**Real values never reach the model — and the way back stays in a vault a human opens.**

`mask` is one native binary that replaces the sensitive values in text, files and
whole directories with opaque pseudonyms such as `⟦人名7⟧`, so what you hand to a
model, an agent or a colleague carries no real names, numbers or addresses. The
masked artefact is what you share; the mapping that turns it back into people
lives in an encrypted vault that only a human's terminal can open.

```
real text ──> mask ──> ⟦人名7⟧ · ⟦電話201⟧ · ⟦メール14⟧ ──> model · agent · colleague
                                                                    │
                            the answer, or the masked files, come back
                                                                    │
                                                                    ▼
                          mask restore ──> real values   (vault passphrase,
                                                          typed on your terminal)
```

The guarantee is the one 1.x had — no real value leaves in the text you share —
and it is now enforced at the other end: mask no longer sits between your client
and an API. It masks first, you send with whatever client you already use, and
the mapping stays on this machine.

- **One self-contained executable** for Windows, macOS (Intel/Apple silicon) and
  Linux (x86_64/aarch64) — no Python, no interpreter, no OpenSSL, no cmake
- **No server, no port, no relay, and no API key to hand it.** Nothing listens,
  nothing is forwarded, and mask never holds a credential for a model provider
- **Two shapes of use, and the difference is the point.** A quick mask
  (`mask notes.md`) is one-way: the table dies with the process, nothing is
  written down, and the output cannot be restored. The export
  (`mask RAW/ WORK/`) writes a masked working copy and records the mapping in
  the vault, so `mask restore` can resolve it next week
- **The vault** (`mask setup --vault`): argon2id at 256 MiB per attempt plus
  XSalsa20-Poly1305, passphrase typed on a terminal only, ten wrong attempts
  lock it, and a lost passphrase loses it — by design, because a recovery path
  is a second key
- **Numbers-only reports.** Every report is counts, line numbers, relative paths
  and sha256 prefixes. The single place a raw value is printed is
  `mask check --explain`, which is local and opt-in — and it, like the
  confirmation prompt, renders document bytes with every control character
  escaped, so a document cannot redraw or retitle the terminal it is shown on
- **An optional local judge** (`[judge]`) gives a second opinion on the
  candidates no rule could settle. It is a local model or a local command, never
  a cloud API; with no judge, every ambiguous candidate is masked and reported

Website: **https://mask.branchead.com/** (static, single file, zero external requests)

Part of the **branchead** series — series auth policy: **https://github.com/yf-1229/branchead/blob/main/series/AUTH.md**

Japanese README: **[README.ja.md](https://github.com/yf-1229/mask/blob/main/README.ja.md)** ／ Questions and usage help:
**[Discussions](https://github.com/yf-1229/mask/discussions)**

## One entrance: the CLI

There is one binary and one way in: the shell. Every command runs locally, and
the only outbound traffic is a configured local judge and the crates.io version
lookup in `mask update`.

| Command | What it is for |
|---|---|
| `mask check` | dry run over text: masked text on stdout, counts and types on stderr. Nothing is written, nothing is sent |
| `mask audit` | dry run over whole files: mask them, then point at the lines that look like names your dictionary does not have |
| `mask dict` | `add` registers a term (or corrects its type), `list` prints `term<TAB>type`, `check` validates the file by counts and line numbers |
| `mask setup` | writes the config and the dictionary the first time; `--check` is the doctor; `--vault` creates the vault (and `--import DIR` seals originals into it) |
| `mask restore` | resolves pseudonyms back to real values from the vault — a human's terminal, a passphrase you type |
| `mask update` | is this binary the newest one, and which `mask` on `PATH` actually wins? |

Quick mask needs no subcommand at all:

```sh
mask notes.md                     # notes_masked.md next to it, one way
mask '090-1234-5678'              # masked text on stdout, like `mask check`
mask < notes.md                   # stdin; --force overwrites, --stdout prints
mask RAW/ WORK/                   # cp-shaped export of a masked working copy (needs a vault)
```

### Quick mask

```sh
mask notes.md                     # -> notes_masked.md, next to the original
mask notes.md --stdout            # print the masked text instead
mask notes.md --force             # replace an existing notes_masked.md
mask a.md b.md                    # several files; each gets its own _masked output
mask '090-1234-5678'              # the argument is the text
mask --text '090-1234-5678'       # …and say so, even if a file has that name
mask < notes.md                   # stdin (a terminal is never read)
```

The original file is never modified. The masked text is written atomically as
`<stem>_masked<ext>` with mode 600, and the report goes to stderr:

```
● quick mask       notes.md → notes_masked.md  (211 chars)
  entities        2  (人名 1, 電話 1)
● suspicious      0
  one-way: this table lives in this process only — the masked text cannot be restored.
  `mask RAW/ WORK/` (with a vault) is the route that keeps the way back.
```

- **Quick mask is one-way by design.** The mapping table lives in that process
  and dies with it, which is why the output needs no table on disk and leaves
  none behind. When the way back matters, use `mask RAW/ WORK/`
- Several existing files may be named in one run. A stale `_masked` file is
  refused **before** anything is masked (exit 1, with a hint), so a delivery
  mistake is never half a run; `--force` overwrites, `--stdout` prints
  (`==> file <==` headers when several)
- One argument that names no file is taken as text — and said out loud
  (`note: no such file … — masked it as text`), so a typo'd path never passes
  for a masked file. `--text` states the intent; `--force` or `--stdout` on text
  is a usage error (exit 2) instead of being ignored
- `--strict` exits 1 when the conservative layer had to mask a likely miss — the
  same gate `mask audit --strict` gives a docs CI
- **A first argument that names a subcommand is always the subcommand**, so a
  file called `check` is masked as `mask ./check`. A single directory argument
  (`mask RAW/`) is a usage error that names the destination form
- Detection is the same detector every other command runs, including the
  conservative layer: a name-shaped run before an honorific and a key-shaped
  string are masked rather than reported

### The vault workflow

A boundary that needs no relay: the directory a model or an agent reads holds
pseudonyms only, and the way back is an encrypted vault only a human's terminal
can open.

```sh
mask setup --vault                        # create the vault (passphrase typed twice, echo off)
mask setup --vault --import RAW/          # …and seal RAW/'s originals in (a copy)
mask RAW/ WORK/                           # WORK/ gets masked files only; the mapping goes in the vault
mask restore WORK/notes.txt               # resolve the pseudonyms (a human's terminal)
mask restore --original list.txt -o /tmp/list.txt   # unseal one original sealed in earlier
```

- **`mask <src> <dst>` is the export.** `src` must be a directory, and `dst` must
  be new or empty: merging into an existing tree is refused unless `--force`,
  because a half-masked mixed tree is the one output that looks complete and is
  not. A destination inside the source tree is refused outright, and the source
  is never modified
- **Every file type fails closed.** UTF-8 text is masked. Images are excluded
  (with the `ocr` feature and its model files, the text inside is extracted and
  masked, and the pixels are never copied — see [Images](#images)). Anything
  else is excluded and counted; `--copy-unknown` copies such a file verbatim as
  a recorded human choice. **Symlinks are never followed** — not in the source
  tree, and not below the destination, where a planted symlink would otherwise
  write outside it
- **`mask setup --vault --import DIR` seals a copy.** The originals are encrypted
  into the vault, nothing is deleted, and the plaintext stays where it is —
  removing it afterwards is your call, and `mask restore --original PATH` unseals
  one of them again
- The report carries counts, excluded relative paths with their reasons, the
  lines the conservative layer had to mask, and a vault summary: new bindings
  and records in total. Never a value. `--strict` exits 1 when a likely miss was
  masked
- **The export is restorable; quick mask is not.** The mapping is merged into
  the vault, and a token the vault already holds keeps its value. Allocation
  happens against the vault, so an id is never handed to a second person; a
  clash fails the export instead of writing a working copy that would restore to
  the wrong value
- **The passphrase is typed on a terminal only.** There is no flag, no
  environment variable and no file form: a passphrase that can arrive from a
  script can arrive from an agent. On a platform without `/dev/tty` the prompt
  reads stdin with echo on, and refuses when stdin is not a terminal. The
  passphrase is held in a zeroizing holder for a 60-second unlock window and
  then dropped; a long export re-prompts when the window closes, and a typo at
  that prompt fails the export with the vault left untouched — sealing is not
  authentication, so a wrong passphrase never re-keys the only copy
- **Ten wrong attempts lock the vault.** Removing the attempt counter by hand is
  the only reset, and no CLI command does it — a deliberate human act, not
  something a script can reach. **A lost passphrase loses the vault**: there is
  no recovery code, because a recovery path is a second key. A short passphrase
  gets a warning at creation time, since it is the weakest part of the
  offline-attack boundary

### The output gate

In 1.x the fail-closed control sat in front of the network: a request that still
carried a real value was not sent. Nothing leaves over HTTP any more, so the
same control moved to the other end.

Every byte mask writes — a quick-masked file, `mask check` / `mask audit`
stdout, each file of an export — is re-read NFKC-normalized and compared
whole-word against every value this session bound. So is every file *name* mask
is about to create: `mask 山田太郎.md` writes `山田太郎_masked.md`, and a name is
not prose, so a value anywhere inside one is a hit without the whole-word
excuse. A hit means the masking layer left a real value somewhere the output
keeps it, so:

- the output is **not written**,
- an export **stops** and the vault is not updated (there is nothing restorable
  behind a tree that failed this check),
- the command **exits 1**.

The report is a line number and a hash prefix, never the value (and for a file
name, a placeholder instead of the name):

```
[output gate] refusing to write
  output gate     1 real value(s) survived masking — nothing was written
  notes_masked.md:12  value sha256:1a2b3c4d
  next            register the term (`mask dict add <term> <type>`) and run it again; the output stays unwritten until then
```

Matching is whole-word, so a value inside a longer word is not a re-mention
(`田中` in `田中町`). **There is no `warn` mode and no flag to add one**: a value
that survived masking is a bug you want to see, not a setting.

### The judge (optional, local)

`[judge]` asks a local AI about the candidates no rule could settle: a lexicon
surname in a name position, a run of kanji before an honorific, a key-shaped
string. Rules and dictionary hits bypass it — they are settled.

- **Two ways to ask.** An OpenAI-compatible `endpoint` plus `model` on this
  machine (requests go to `<endpoint>/chat/completions`), or any local `command`
  — the candidate goes in on stdin as the same prompt, and the answer comes back
  on stdout as one verdict word (`confirm` / `reject` / `ambiguous`) or a JSON
  object holding one. stderr is ignored and nothing is spawned through a shell.
  Name one of the two, never both; `model` without `endpoint`, and an empty
  command, are refused when the config is read
- **The endpoint must be on this machine**: `127.0.0.1`, `::1` or `localhost`.
  Anything else is refused at config-load time, before a single candidate is
  read, because the candidates carry the real values.
  `allow_remote = true` is the recorded human exception — it sends them off the
  machine
- **Verdicts are `confirm` / `reject` / `ambiguous`.** A timeout, a crash, a
  non-answer or an unparseable answer is `ambiguous`, which masks. A silent
  "reject" — the one answer that would leave a value in place — never happens by
  accident; `timeout_seconds` bounds the wait and the child is killed when it
  expires
- **Interactive confirmation** for whatever is still ambiguous, on `/dev/tty`
  only: `[y] mask`, `[n] skip`, `[a] always mask this value for the rest of the
  run`, `[d] register the term` (the same validation as `mask dict add`, then
  mask it). With no terminal — a pipe, CI — or with `-y` / `--yes`
  (`--no-interactive`), nothing is asked and the candidate is masked
- **With no judge configured, everything ambiguous is masked and reported.** No
  judge is a supported way to run, and the conservative layer is why it stays
  safe
- The stderr report gains one numbers-only line when a judge or a prompt was
  involved:

  ```
  judge           confirm=0 reject=0 ambiguous=1 / answered=0 (masked fail-closed: 1)
  ```

`mask setup --check` probes a configured judge once with a synthetic candidate,
so "it answers" is a demonstration rather than a reading of settings.

### CLI contract

What a command writes where, and what its exit status means. `tests/cli.rs` pins
this table cell by cell.

| Command | stdout | stderr | 0 | 1 | 2 |
|---|---|---|---|---|---|
| `mask FILE…` | — (the masked text with `--stdout`) | report, judge line, one-way note | written (or printed) | an output file already exists without `--force`; the output gate refused; `--strict` had to mask a likely miss | unknown option; several arguments that are not files; a directory with no destination |
| `mask '…'` / `mask --text '…'` | masked text | report, judge line, one-way note, `no such file` note | printed (finding a value is the tool working) | the output gate refused; `--strict` had to mask a likely miss | `--force` or `--stdout` given for text; `--text` without text |
| `mask < file` | masked text | report, judge line, one-way note | printed | the output gate refused; `--strict` had to mask a likely miss | no input (stdin is a terminal, or empty) |
| `mask RAW/ WORK/` | — | counts, excluded paths and reasons, likely-miss lines, vault summary, judge line | written | no vault; the destination is not empty and `--force` was not given; the destination is inside the source; the output gate stopped it; a token clash; `--strict` had to mask a likely miss; the shell belongs to an agent | `mask RAW/` with no destination |
| `mask check` | masked text | `[mask check]` panel (entities by type, length), judge line — or one JSON line with `--json` | printed (finding a value is the tool working) | the output gate refused; no text given | unknown flag |
| `mask check --explain` | masked text | the same, plus the accepted span table (offsets, layer, rule) and the raw values — local opt-in | printed | the output gate refused; no text given | unknown flag |
| `mask audit` | masked text (`==> file <==` per file; nothing with `--no-output`) | per-file report: entities, suspicious spans, line numbers | reported | `--strict` had to report a suspicious span; the output gate refused; no input | unknown flag |
| `mask dict add` | one line (`added person …`, `updated …`, `already registered as …`) | a note when the config points somewhere else, or at the next run picking it up | written | the file cannot be read back | unknown type; a term the validator refuses |
| `mask dict list` | `term<TAB>type` per line | the term count, or `(no terms in …)` | listed (an empty or missing file is an answer) | the file cannot be read | — |
| `mask dict check` | the validation report (terms, skipped lines) | a warning that skipped lines never mask | every line parsed | skipped lines, or the file was not found | — |
| `mask setup` | the panel: config, dictionary, proxy env, the masking demonstration, judge line | next steps | written | the config already exists and `--force` was not given; the shell belongs to an agent | — |
| `mask setup --check` | the doctor panel | — | nothing to fix | something to fix, a parse error, or no config found | — |
| `mask setup --vault` | — | created / kept / import messages, next steps | created, or kept exactly as it was | the passphrases differ; a wrong passphrase; a write error; the shell belongs to an agent | `--check` together with `--vault`; `--import` or `--vault-path` without `--vault` |
| `mask restore` | the restored text, or the unsealed original's bytes | counts only (`N token(s) resolved, N unresolved, N record(s) in the vault`) | resolved | no vault; a wrong passphrase; a locked vault; the shell belongs to an agent | no input |
| `mask update` | the `PATH` table, or `--json` | next steps, or `nothing to do` | nothing to do, or `--offline` | a newer release, a shadowing copy on `PATH`, or the crates.io lookup failed | — |

Two rules behind the table:

- **stdout is the result, stderr is the explanation.** Masked text and restored
  text can be piped or redirected; counts, prompts and hints never join them.
- **A refusal is not a success.** Exit 1 means "read this and act", exit 2 means
  "the arguments did not make sense". Nothing was written in either case.

Where the `2` column says `—`, the command has no exit-2 case of its own; clap
still rejects an unknown flag or an unexpected argument with exit 2 for every
command, before any of this runs.

## How detection works (no model download)

Four layers, in the order they outrank each other: rule > dictionary > lexicon >
suspect. Everything ships inside the binary.

1. **Rules** — emails, phone numbers (hyphenated, parenthesised, full-width, and
   `+81` form), postal addresses, bank accounts and card numbers, with explicit
   boundary guards so a date (`2019-04-01`) never registers as a phone number.
2. **User dictionary** — `dictionary.tsv` (`term<TAB>type`), longest match first
   and highest trust on span ties, for the names that matter in your operation.
   `mask dict add` writes it atomically, keeping comments and line endings. A
   **configured dictionary that cannot be read is an error**, not an empty
   dictionary: running without your terms would silently mask less than you set
   up, which is the failure this project refuses to make silent. Every command
   reads the file once, when it starts — there is no live reload, because there
   is no long-running process to reload anything.
3. **Built-in name detection** — an offline surname lexicon (540+ names in
   `src/detect/surnames.txt`) plus a given-name extension that stops at
   honorifics and function words. No model file, no download, instant start.
4. **The suspect layer** — spans no rule claimed, marked `Source::Suspect`: a
   2–4 kanji run left bare before an honorific (`鈴木一郎様`), and a string too
   random to be prose (32+ characters mixing letters with digits and at least a
   dozen distinct characters — the shape of a key or a token). On the masking
   entrances (quick mask, `check`, the export) they leave as `⟦人名…⟧` /
   `⟦秘密…⟧`; `mask audit` points at them without masking them, so the line
   number next to a hint means something. Over-masking is this project's failure
   direction, and it stays visible: the report counts the spans, `--strict` exits
   1, and the judge is asked about exactly these.

Trade-off, stated plainly: a lexicon has narrower recall than a statistical NER
model on unfamiliar names, rare orthographies and kana spellings, and a name
written in kana — or longer than four characters — is not even pointed at by the
miss hint. That is why the dictionary is the layer to reach for: it is exact, it
outranks the built-in detector on span ties, and registering a term is
`mask dict add`.

The canary corpus (`tests/corpus/canary.txt`, checked by `tests/corpus.rs`) is
how recall is pinned rather than promised: a case is a block of text plus the
values that must be detected in it, and `tests/corpus.rs` verifies every expected
value really occurs in its own text. A miss in *your* documents belongs in your
dictionary (`mask audit` names the lines, `mask dict add` registers them); a miss
mask should have caught belongs in the corpus as a **shape** — the surrounding
sentence with the value replaced, never the value itself. Widening the lexicon
and the corpus are small, separate changes; shipping a statistical model is an
anti-goal, because a model download on first run is the dependency this tool
exists to remove.

## Images

An image is the one channel the text detector cannot read, so the export treats
it as content to exclude, not content to forward. **Pixels never leave and are
never copied.** There is no `pass` mode any more.

| Build / config | What an image in an export becomes |
|---|---|
| No `ocr` feature | Excluded and counted. The report says so per file |
| `--features ocr`, no model directory | Excluded and counted — never copied |
| `--features ocr` with models | The text inside is read and run through the same detector. The image itself is still excluded; the **masked** text is written next to it as `<path>.txt`, so the model keeps the content and loses the values |
| Any build, unreadable / oversized (25 MP or 32 MiB) / text-free image | Excluded and counted, never passed |

### The `ocr` feature (opt-in add-on)

The default build has no OCR. Building with `--features ocr` adds pure-Rust ONNX
inference (tract — no onnxruntime, no Python; the single-binary promise holds)
running PP-OCRv4 models: text detection (`ch_PP-OCRv4_det`) and Japanese
recognition (`japan_PP-OCRv4_rec`), both Apache-2.0.

The models are opt-in data files, exactly like `dictionary.tsv`. Put `det.onnx`,
`rec.onnx` and `japan_dict.txt` in a directory and either set
`[mask] ocr_models = "…"` or use the default search order: `ocr-models/` next to
the binary, then `~/.config/mask/ocr-models/`. One-time download (Apache-2.0
mirrors of the official PP-OCRv4 models):

```sh
mkdir ocr-models
curl -sL -o ocr-models/det.onnx \
  https://huggingface.co/cycloneboy/ch_PP-OCRv4_det_infer/resolve/main/model.onnx
curl -sL -o ocr-models/rec.onnx \
  https://huggingface.co/cycloneboy/japan_PP-OCRv4_rec_infer/resolve/main/model.onnx
curl -sL -o ocr-models/japan_dict.txt \
  https://huggingface.co/cycloneboy/japan_PP-OCRv4_rec_infer/resolve/main/japan_dict.txt
```

Cost, stated plainly: OCR runs before the file is written — a fraction of a
second to a few seconds per image on CPU — and a photo with no readable text
cannot be vouched for, so it is excluded rather than copied. OCR widens the
detector's reach; it is not a proof that a picture is clean.

## Why it fails closed

"Nothing real leaves" is guaranteed structurally, not by the quality of
detection. Five layers, weakest assumption last:

1. **Detection** — the four layers above decide what a value is, including the
   conservative layer that masks what it could not rule out.
2. **The output gate** — before anything is written, the bytes are re-read
   NFKC-normalized and compared whole-word against every value this run bound. A
   survivor means no write at all, and exit 1. There is no off switch.
3. **The vault's crypto and the human-only unlock** — the mapping and the sealed
   originals exist on disk only as XSalsa20-Poly1305 ciphertext under an argon2id
   key (256 MiB per attempt). The passphrase has no flag, environment variable or
   file form; ten wrong attempts lock the vault; a tampered blob fails
   authentication instead of half-opening; a wrong passphrase never re-keys the
   only copy.
4. **Atomic, owner-only writes** — every file mask writes is created as a temp
   file in the same directory, mode 600 from the moment it exists, under a name
   drawn from the OS CSPRNG and created exclusively (so a planted symlink or a
   pre-made `0666` file cannot redirect or loosen it), and the rename is the
   commit point. A reader never sees a half-written file, and a failed write
   does not replace the file that was already there.
5. **The canary tests** — `tests/corpus.rs`, the output-gate cases in
   `tests/cli.rs` and `tests/export.rs`, and the vault round trip in
   `tests/vault_cli.rs` assert the properties above, so a regression stops in CI
   on all three platforms rather than in your documents.

What is guaranteed: **a value this run detected never reaches a written
artefact.** What is not: a value that was never detected. That is the
known-unknowns boundary, and the honest statement of it is in
[SECURITY.md](https://github.com/yf-1229/mask/blob/main/SECURITY.md): the corpus
is a regression gate, not a proof of completeness, and no list of layers turns an
undetected name into a pseudonym.

## Keeping the vault out of an AI agent's hands

`mask` is built to be used *by* agents — they paste text into it, they read the
masked working copy. The opposite direction needs a wall, because the vault is
the only way back to the real values.

Four commands refuse a shell that belongs to an AI agent:

| Command | Why it is the operator's |
|---|---|
| `mask setup` | It writes your config — the file that names your dictionary and your judge |
| `mask setup --vault` (with or without `--import`) | It sets the passphrase that is the only way back, and seals originals under it |
| `mask RAW/ WORK/` | It can write the vault: the export records its mapping there |
| `mask restore` | It produces the real values themselves |

Detection is two independent reads: the environment markers an agent sets
(`VIBE_SESSION`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CURSOR_AGENT`,
`CODEX_SANDBOX`, `GEMINI_CLI`, `COPILOT_AGENT`, `OPENCODE_SESSION`,
`AIDER_SESSION`) and the parent process chain (`/proc` on Linux). An agent can
rename a variable; it cannot change who its parent is.

The chain walk has three outcomes, and the third is the one that matters: an
agent ancestor, a chain that reaches a login/init process (a human), or
**unproven** — the process was re-parented to init, a `/proc` entry could not be
read, the chain repeats, or this build has no `/proc` at all. An unproven origin
is refused unless the process still holds a controlling terminal, which a
human's shell has and a detached process does not.

```
$ mask setup
error: refusing to write the config: this shell belongs to an AI agent (VIBE_SESSION is set).
This is an operator action: it touches the vault (the only way back to the
real values) or writes your config. Run it from your own terminal, or pass
--allow-agent-host if this really is meant to run under an agent.
```

`--allow-agent-host` is the explicit override, and it is a **flag only**: the
`MASK_ALLOW_AGENT_HOST` environment variable that did the same in 1.x is gone,
because a variable is the easier thing for a script to set.

**The maskers still run anywhere.** `mask check`, `mask audit`, `mask dict` and
quick mask are not gated: they may read the data they are given, and they cannot
write the vault, unseal an original, or send anything off the box.

The second layer is the repository contract:

| Layer | What it stops |
|---|---|
| `AGENTS.md` (read by Vibe, Claude Code, Codex and others) | An agent working in this checkout treating the vault, the config or the dictionary as task material. The contract states the boundary and says to stop and ask |
| `scripts/agent-guard.sh` | The same rules as code, before the command runs: a `pre_tool` hook for Vibe and Claude Code, wired in `.vibe/hooks.toml` and `.claude/settings.json`. It matches `mask` as an executable in command position, so working in a checkout named `mask` is not mistaken for running the CLI; it judges what the shell will run, not the spelling typed (`mask 'dict' list` is the same command); and it refuses to be edited — its own script, the hook config and the deny lists cannot be write targets for the agent, because one allowed edit there rewrites the rules for every later call. It has a self-test (`sh scripts/agent-guard.sh --self-test`) that CI runs |
| Layout | The real config and the vault live in `~/.config/mask`, outside any checkout, where agent harnesses refuse by default. `mask.toml` is gitignored here and should not exist in the tree |

Two things to know rather than discover: the repository guards only load in a
folder the human has marked trusted, so treat them as the visible half — the
runtime gate still applies; and clearing an agent's own marker variable is not a
workaround, because the ancestry walk does not read variables.

## Install

Four ways in. The first two need no toolchain.

### Debian / Ubuntu — one file

```sh
curl -fsSLO https://github.com/yf-1229/mask/releases/latest/download/mask_amd64.deb
sudo apt install ./mask_amd64.deb
```

`apt install ./file.deb`, not `dpkg -i`: the package depends on `libc6` and
`ca-certificates` (rustls reads the system root store), and apt resolves both. On
ARM the file is `mask_arm64.deb`; the versioned name (`mask_2.0.0_amd64.deb`) is
what apt records, so `apt show mask` and `apt remove mask` behave as you expect.

The package ships the binary, `man mask`, and the documents under
`/usr/share/doc/mask/` (`README.md`, `CHANGELOG.md`, `mask.toml.example`). It
ships **no service and no `/etc` config** on purpose: mask is a command you run,
not a daemon to enable, and the config names your dictionary and your judge — so
it stays in your own home directory with mode 600, outside any checkout a coding
agent works in.

The glibc floor is a declared `Depends`, taken from the symbol versions the
binary actually imports (`libc6 (>= 2.34)` for a current build), so `apt` on an
older release refuses the package instead of installing a binary that cannot
start.

### Linux / macOS — one line

```sh
curl -fsSL https://mask.branchead.com/install.sh | sh
```

Picks the build for this machine, checks it against the release's `SHA256SUMS`,
and installs to `~/.local/bin` (`/usr/local/bin` as root, `--prefix DIR`
otherwise). It writes no config, starts nothing, and holds no credential. Re-run
it to upgrade; `--uninstall` removes the binary and leaves your config and
dictionary alone.

Read it first if you prefer — it is POSIX `sh` and says what it will do — and pin
a version when repeatability matters:

```sh
curl -fsSL https://mask.branchead.com/install.sh -o install.sh && less install.sh
sh install.sh --dry-run      # the URL and the destination, nothing downloaded
curl -fsSL https://mask.branchead.com/install.sh | sh -s -- --version 2.0.0
```

Every asset in a release is covered by one `SHA256SUMS`, so a package downloaded
by hand can be checked the way the script checks the binary:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Bare `mask-<target>` binaries (Windows x86_64 included) are attached to the same
release.

### Rust — `cargo install`

```sh
cargo install mask-gateway   # -> ~/.cargo/bin/mask
mask --version
```

The package is `mask-gateway` because crates.io's `mask` belongs to another
project; the installed binary is still `mask`. Needs the
[Rust toolchain](https://rustup.rs) (1.88+).

### First config — `mask setup`

The config is read by every command, so it is worth writing it once from your own
terminal:

```sh
mask setup                 # writes the config (600) and the dictionary
mask setup --check         # the doctor: what is missing, without printing a value
```

- It writes only what is missing: an existing config is left untouched (and says
  so, exit 1), so re-running it is safe. `--force` regenerates the config. The
  **dictionary is never overwritten, not even by `--force`** — it holds your own
  terms, and `mask dict add` wrote them
- The file is created atomically with mode 600 — the temporary file is 600 from
  the moment it exists. It names your dictionary and, optionally, the local
  judge; there is no key in it
- It ends with a **demonstration, not a promise**: the same detector the commands
  run is applied to a fixed sample, and the masked result is printed. No network,
  no model, no config of yours involved:

  ```
  ● config          ~/.config/mask/mask.toml  (mode 600)
  ● dictionary      ~/.config/mask/dictionary.tsv  (created, 0 terms)
    proxy env       none set (outbound calls go direct)
  ● masking         works — 「山田太郎さんに 090-1234-5678 で連絡する」→「⟦人名7⟧さんに ⟦電話201⟧ で連絡する」  (2 replacements, local)
  ● judge           not configured — ambiguous candidates are masked and reported
  ```

  (The numbers in a pseudonym vary per run.) A sample that comes back unmasked is
  a failure, not a warning
- It reports whether `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` are
  **set or unset** — never the URL, which can carry credentials. The judge and
  `mask update` are the only outbound calls left, and a proxy belongs in the
  environment
- It refuses an AI agent's shell (see above): it writes the config the vault
  workflow depends on
- Exit status: 0 when it writes; 1 when the config already exists without
  `--force`, or when the agent guard refuses

`mask setup --check` is the doctor. It writes nothing and prints no value:

```
mask setup --check — ~/.config/mask/mask.toml
● file          mode 600 — owner only
● dictionary    not configured — rules and the built-in name detector only
● masking       works — sample → 「⟦人名172⟧さんに ⟦電話60⟧ で連絡する」  (2 entities, no network)
● judge         not configured — ambiguous candidates are masked and reported
● images        this build has no `ocr` feature — images are excluded, pixels are never copied
● proxy env     none set (outbound calls go direct)
● env           no MASK_* override in this shell

● nothing to fix — every command reads this file
```

It parses the file, reports its mode (and says `chmod 600 it` when the file is
readable beyond its owner), counts the dictionary's terms and skipped lines,
runs the masking canary, probes a configured judge once, reports the image
situation, and names any `MASK_*` variable that overrides the file. Exit 1 when
anything needs fixing, or when there is no config to check.

### Updating

`cargo install mask-gateway` does not replace a binary that is already there: it
answers `already installed` and leaves the old one. A copy earlier on `PATH`
(`~/.local/bin` from `cargo install --path . --root`, or `/usr/local/bin` from
the `.deb`) keeps winning even after a fresh install. Both show up as "the
version never changes".

```sh
mask update         # what is installed, what is published, which copy wins on PATH
mask update --json  # {"installed", "latest", "up_to_date", …} for a script
```

`mask update` lists every `mask` on `PATH` with the version each one reports,
then asks crates.io for the newest published version. It exits 1 when something
needs doing (a shadowing copy, or a newer release) and 0 when nothing does, and
it fails closed: an unreachable crates.io reads "could not be queried", never
"up to date". `--offline` skips the lookup and only resolves `PATH` (and exits
0); `--timeout` (default 5 seconds) bounds the lookup. Self-update is
deliberately not implemented — the routes below are the ones that work.

Pick the route you installed with:

| Installed with | Update with |
|---|---|
| `cargo install mask-gateway` | `cargo install mask-gateway --force` (replaces `~/.cargo/bin/mask`) |
| `install.sh` | re-run `curl -fsSL https://mask.branchead.com/install.sh \| sh` |
| `.deb` | download the newer `mask_amd64.deb`, `sudo apt install ./mask_amd64.deb` |
| a checkout | `git pull && cargo install --path . --root "$HOME/.local"` |

Then confirm which file your shell actually starts:

```sh
which -a mask     # every copy, in the order PATH tries them
mask --version    # what the bare name resolves to
```

If a stale copy is listed first, remove it (`rm ~/.local/bin/mask`) or make the
new one win; `mask update` names that case as "a copy that shadows the binary you
run".

### From source

```sh
git clone https://github.com/yf-1229/mask.git && cd mask
cargo build --release                    # target/release/mask(.exe)
./target/release/mask setup              # ~/.config/mask/mask.toml, mode 600
$EDITOR ~/.config/mask/mask.toml         # name your dictionary; optionally the judge
```

There is no third step: nothing to start, no port to open. `mask setup` is the
one-command form of `cp mask.toml.example …`, `chmod 600`, and creating an empty
dictionary; `mask.toml.example` stays the reference for every key, and a
hand-written file is read the same way. The config lives outside the checkout on
purpose — that is where coding agents run.

Resolution order, first match wins: `--config <path>`, `$MASK_CONFIG`,
`$XDG_CONFIG_HOME/mask/mask.toml` (`~/.config/mask/mask.toml` by default), then
`./mask.toml`. A checkout-local `mask.toml` still works — it is gitignored — but
it puts your dictionary path inside the tree an agent works in.

Requires the [Rust toolchain](https://rustup.rs) (1.88+). Nothing else: TLS is
rustls with the system root store, crypto is pure Rust, and the release profile
is stripped and LTO'd.

Building does not put `mask` on your `PATH` — the binary stays in `target/`. If
you want the bare `mask …` commands this README uses, install it once:

```sh
cargo install --path . --root "$HOME/.local"   # -> ~/.local/bin/mask
mask --version
```

`~/.local/bin` is on `PATH` on most distributions; if `mask: command not found`
still appears, use `./target/release/mask` instead, or add the directory to your
shell profile.

## Migrating from 1.x

The purpose is unchanged; the relay is gone. What that means for an existing
setup:

**Unchanged on purpose.** The vault format, the dictionary format and the canary
corpus: an existing vault and an existing `dictionary.tsv` keep working with no
migration step. The one-way quick mask, the atomic owner-only writes and the
vault's sealed table with its attempt lockout are the same designs.

**Refused, by name, rather than ignored.** A 1.x config that still has `[server]`,
`[upstream]` or `[gateway]` is rejected when it loads, so an old posture cannot
look like a current one: `[server] was removed in 2.0 …`, `[upstream] was removed
in 2.0 …`, `[gateway] was removed in 2.0 …`. Delete those sections.
`[session] scope = "request"` is refused too — one CLI process is one command,
so there is no per-request table to reset; use `"global"`.

**`gateway.ocr_models` moves to `[mask] ocr_models`.** That is the only key that
survives the removal.

**The removed subcommands answer for themselves.** `serve`, `server`, `chat`,
`status` and `session` print
`error: mask <name> was removed in 2.0 — <why>` and exit 2. Nothing is
masked and nothing is served. What replaces them: `mask check --explain` shows
what a run would mask, `mask check` / `mask audit` are the dry runs, and the
stderr report is the only indicator surface.

**The removed environment variables** (they governed a process that no longer
exists): every `MASK_SERVER_*`, `MASK_UPSTREAM_*`, `MASK_GATEWAY_*`, and
`MASK_LEAK_GATE`, `MASK_HANDOFF_*`, `MASK_ADMIN_*`, `MASK_AGENT_HOST_GUARD`,
`MASK_ALLOW_AGENT_HOST`, `MASK_STATUS_PUBLIC`. `--allow-agent-host` remains, as a
flag.

**Gone with the gateway:** the admin channel and the operator token, the
allowlist of additional paths, the image `pass` mode, and the encrypted envelope
used to share a mapping table between machines. The envelope cryptography
survives as a library — `mask::sealed` (`box_seal` / `box_open`) is what the
vault is built on — but there is no longer a command that exports a table off the
box.

**If you need the proxy**, stay on 1.x (1.1.x). A harness whose endpoint you
cannot change, or a process that must relay traffic through one host, is a
different threat model, and there is no compatibility flag and no plan to add
one. The same guarantee is available here by masking first: `mask RAW/ WORK/`,
hand the working copy to the tool, and `mask restore` whatever comes back.

## First run — what actually goes wrong

Every message here names the fix, so a refusal never looks like a broken build.

| Symptom | Why | Fix |
|---|---|---|
| `mask: command not found` | built, never installed | `cargo install --path . --root "$HOME/.local"`, or add the directory to `PATH` |
| `error: mask <name> was removed in 2.0 — …` (exit 2) | a 1.x subcommand (`serve`, `chat`, `status`, …); there is no relay any more | use `mask check` / `mask audit` / `mask RAW/ WORK/`; `mask --help` lists what is left |
| `error: [server] was removed in 2.0 …` / `[upstream] …` / `[gateway] …` | a 1.x config file is being read | delete those sections; `gateway.ocr_models` becomes `[mask] ocr_models` |
| `error: session.scope = "request" was removed in 2.0 …` | a per-request table needs a request boundary | use `scope = "global"`, or remove the line (it is the default) |
| `error: cannot load dictionary <path>: …` | the config names a dictionary that cannot be read — fail-closed, not an empty dictionary | create it with `mask dict add <term>`, or fix `[mask] dictionary`; `mask dict check` reports skipped lines by number |
| `error: judge.endpoint "…" is not on this machine (…)` | the endpoint is not loopback and candidates carry real values | point it at `127.0.0.1` / `::1` / `localhost`, or record `allow_remote = true` deliberately |
| the judge's candidate is masked and the line says `masked fail-closed` | the judge timed out, crashed or answered something unparseable — that is `ambiguous`, which masks | leave it: masking is the intended answer. A faster local model, or a longer `timeout_seconds`, only changes how often you are asked |
| a passphrase prompt never appears, the run fails instead | the passphrase is typed on a terminal only | run it from your own terminal; no flag, environment variable or file form exists |
| `[output gate] refusing to write` + a line number and a `sha256:` prefix | a value this run detected survived masking in the output, or is part of a file name this run was about to create | nothing was written. Register the term (`mask dict add`), run it again, and please report the miss — the prefix identifies the value without printing it |
| `error: notes_masked.md already exists (the original file is never modified)` | quick mask never overwrites its own output | `--force` to replace it, or `--stdout` to print |
| `note: no such file … — masked it as text` | the argument names no existing file, so it was masked as text (exit 0) | fix the path; `--text` states that the argument really is text |
| `mask check '…'` ran, but a file named `check` was expected | a first argument that names a subcommand is always the subcommand | name the file as a path: `mask ./check` |
| `error: no text given (pass it as an argument or pipe via stdin)` | neither route carried text | quote the text: `mask check '…'`, or pipe it |
| `error: no input: name a file, quote the text, or pipe it` (exit 2) | no argument, and stdin was a terminal | `mask < notes.md` or name the file |
| `error: no vault at …` | the export records its mapping in a vault, and there is none | `mask setup --vault` (a human's terminal, a passphrase you can type) |
| `error: … is not empty (refusing to merge into it …)` | a half-masked mixed tree looks complete and is not | export into a new directory, or pass `--force` when you mean to write into that one |
| `error: refusing to write the config: this shell belongs to an AI agent (VIBE_SESSION is set).` | the agent guard, working as designed | run it from your own terminal, or pass `--allow-agent-host` deliberately |
| `error: refusing to …: who owns this shell cannot be proven (…)` | no agent was named, but the ancestry was cut (a double fork, an unreadable `/proc`) and the process has no controlling terminal | run it from your own terminal; a container entrypoint or a detached job needs `--allow-agent-host` |
| `error: cannot find a trusted stty …` / `error: cannot turn terminal echo off …` | the passphrase prompt will not read a secret that would be displayed | install `stty` at `/bin/stty` or `/usr/bin/stty` (mode not group- or world-writable), or run the command on a host that has it |
| `error: could not be queried: crates.io unreachable` | `mask update` had no route to crates.io | retry, or `mask update --offline` for the `PATH` half only |
| `mask --version` unchanged after installing, and cargo says `already installed` | cargo does not replace an existing binary, and a copy earlier on `PATH` wins over a newer one | `mask update` (it lists every copy), then `cargo install mask-gateway --force` — or remove the stale file it names |
| `download failed …` / `cannot fetch … — refusing to install an unverified binary` | the release asset never arrived: no route, a proxy in between, or a tag with no such asset | retry over `https`; or skip the downloader — `cargo install mask-gateway`, or the `.deb` |
| `checksum mismatch for mask-… — nothing was installed` | what arrived is not what the release's `SHA256SUMS` recorded | download again; do not reach for `--no-verify` — if it repeats, take the `.deb` or build from source |
| `no prebuilt binary for <target> — build from source` | releases cover x86_64 and aarch64 only | `cargo install mask-gateway`, or build from source in a checkout |

## Configuration

`mask setup` writes this file for you (mode 600, in the config directory), and
`mask setup --check` reports what it can and cannot do without printing a value.
`mask.toml.example` is the reference, with the reason each key exists:

```toml
[mask]
use_ner = true                   # built-in name detection (lexicon, no model download)
# dictionary = "dictionary.tsv"   # TSV: <term>\t<type>. `mask dict add` writes it;
                                  # every command reads it once, when it starts
# ocr_models = "/path/to/ocr-models"   # only for builds with --features ocr. When
                                       # absent, image files are excluded from an
                                       # export and their pixels are never copied

[session]
capacity = 256     # entities one command can bind before it refuses more. Going
                   # over fails the command; it never reuses an id

[judge]
# A local correctness judge, for the candidates no rule could settle. Optional:
# with no judge, every ambiguous candidate is masked and reported (fail-closed).
#
# Candidates carry the real values, so the endpoint must be on this machine:
# 127.0.0.1, ::1 or localhost. `allow_remote = true` is the recorded human
# exception. Name either an endpoint or a command, never both.
#
# endpoint = "http://127.0.0.1:11434/v1"   # any OpenAI-compatible local server
# model = "qwen2.5:7b"                     # that server's model name
# command = ["my-local-judge", "--one-shot"]   # or any local CLI: the candidate
                                              # goes in on stdin, one verdict on
                                              # stdout (confirm/reject/ambiguous)
# timeout_seconds = 10     # per candidate; a timeout is "ambiguous", so it masks
# context_chars = 64       # characters of context either side of the candidate
# allow_remote = false     # true only if that really is your own machine's address
```

Environment variables override the file (defaults < file < `MASK_*` < CLI flags),
and the ones that still work are: `MASK_CONFIG`, `MASK_USE_NER`,
`MASK_DICTIONARY`, `MASK_SESSION_CAPACITY`, `MASK_OCR_MODELS`,
`MASK_JUDGE_ENDPOINT`, `MASK_JUDGE_MODEL`, `MASK_JUDGE_COMMAND`,
`MASK_JUDGE_TIMEOUT_SECONDS`, `MASK_JUDGE_CONTEXT_CHARS`,
`MASK_JUDGE_ALLOW_REMOTE`, and `MASK_UPDATE_URL` (which points `mask update`'s
crates.io lookup at a mirror or a test server — the answer is a version number,
so a wrong URL can only produce a wrong number). Every 1.x variable that governed
the relay is gone; the [migration section](#migrating-from-1x) lists them.

Resolution order, first match wins: `--config <path>`, `$MASK_CONFIG`,
`$XDG_CONFIG_HOME/mask/mask.toml` (`~/.config/mask/mask.toml`, or
`%APPDATA%\mask\mask.toml` on Windows), then `./mask.toml`. The config directory
outranks the working directory on purpose: a checkout is somewhere an agent
writes. Keep the real file there with mode 600.

A 1.x file is refused by name rather than half-read (`[server]`, `[upstream]`,
`[gateway]`, and `[session] scope = "request"`), so an old posture cannot look
like a current one.

Dictionary types: `person` / `org` / `location` / `address` / `phone` / `email` /
`account` / `card` / `secret`. The last one is what a key-shaped string from the
conservative layer is registered as (`⟦秘密7⟧`).

## Current limitations

- **Detection is lexicon-based, not statistical.** Unfamiliar names, rare
  orthographies and kana spellings need an entry in your dictionary
  (`mask dict add`). The miss hint points at kanji runs before an honorific only:
  kana names, and names longer than four characters, are not pointed at
- **There is no relay.** mask does not sit between your client and a provider, so
  it cannot mask a conversation in flight. The workflow is mask first
  (`mask RAW/ WORK/`, or `mask check` for a snippet), send the masked text with
  your own client, and `mask restore` the answer
- **Images need the `ocr` feature** and its model files. Without them an image is
  excluded from an export and counted — never copied, never passed
- **The judge needs a local model or a local command.** A cloud API is out of
  scope: the candidates carry the real values, and the endpoint is refused at
  config-load time unless it is on this machine
- **`mask restore` is a human-terminal act.** The passphrase has no scriptable
  form, which is the point, and it means restoring cannot be part of an
  unattended pipeline
- **Cloud services whose address you cannot change** (a web chat, a hosted
  assistant) are out of scope. There is no proxy mode to fall back on: mask the
  text and paste the result
- **Over-masking is a real cost.** The conservative layer can mask a word that
  was never a secret. It is the failure direction this project chooses — a
  needless pseudonym appears in the report and in `restore`'s output, while a
  missed value appears nowhere — but it is a cost to readability, and the
  reported line numbers are how you see it happening

## Tests

```sh
cargo test          # 245 tests
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

The count is 245 across the unit suite and fourteen integration binaries (74 in
the library, and the rest spread over `tests/pipeline.rs`, `tests/cli.rs`,
`tests/dictionary.rs`, `tests/export.rs`, `tests/vault_cli.rs` and the others).
There is one `#[ignore]`d test — the real PP-OCRv4 engine on a rendered page —
which needs `--features ocr`, a model directory in `MASK_OCR_MODELS`, and
`cargo test -- --ignored`.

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

The suite needs no config, no network and no vault of yours: it writes its own
temporary directories and fake judges.

## Website

`site/index.html` — one static, self-contained page: what mask does, the two
shapes of use (one-way quick mask and the vault export), and an honest list of
what it cannot do. No setup script to copy, no service to start. `site/en/index.html`
is the same page in English at
**https://mask.branchead.com/en/**; the two carry `hreflang` alternates and a
header switch, so each is a single file with no shared asset to build. No
JavaScript, no CDN, no external font; `site/_headers` enforces that with a CSP
that has no network endpoint.

The OGP card (`site/og.png`) is generated from `docs/og-card.html`:

```sh
google-chrome --headless=new --hide-scrollbars --window-size=1200,630 \
  --force-device-scale-factor=1 --screenshot=site/og.png \
  "file://$PWD/docs/og-card.html"
```

Preview it with any static file server:

```sh
python3 -m http.server 8877 -d site     # http://127.0.0.1:8877
```

Published at **https://mask.branchead.com/** as an assets-only Cloudflare Worker
on its own subdomain (`wrangler.jsonc`):

```sh
npx wrangler deploy
```

`site/_headers` ships a strict CSP (`default-src 'none'`, inline style only,
`img-src 'self' data:`) that blocks every external request — including the RUM
beacon Cloudflare's edge injects into HTML responses — so "no external requests"
is enforced rather than promised.

## Security

See [SECURITY.md](https://github.com/yf-1229/mask/blob/main/SECURITY.md) for the threat model — what mask
guarantees, what it explicitly does not, and how to report a vulnerability. Please
do not open a public issue for a security report.

## License

[MIT](https://github.com/yf-1229/mask/blob/main/LICENSE) © 2026 Yuta Fujiwara
