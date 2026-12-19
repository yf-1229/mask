# Security policy

`mask` handles personal data by design, so its own failure modes matter. This
document states what the project claims to guarantee, what it explicitly does
not, and how to report a problem.

## Reporting a vulnerability

**Do not open a public issue for a security report.**

Use GitHub's private reporting: **Security → Report a vulnerability** on
<https://github.com/yf-1229/mask/security/advisories/new>.

Please include:

- the version or commit you tested
- the configuration (`mask.toml` with secrets redacted)
- a minimal reproduction — ideally a failing test
- what you expected versus what happened

You can expect an acknowledgement within 7 days and an assessment within 30
days. This is a single-maintainer project; there is no bug bounty.

## Supported versions

Only the latest release is supported; fixes land on `main` and ship in the next
tag. Prebuilt binaries for Windows, macOS and Linux are built from that same tag
in CI, so what you run is what was tested.

2.0 removed the relay: there is no server, no proxy entrance and no admin
channel. 1.x is not maintained — if you need the proxy, stay on 1.1.x and read
that version's document.

## Verifying a download

The release pipeline publishes one `SHA256SUMS` covering every asset it uploads,
and both front doors check against it:

- `scripts/install.sh` downloads `mask-<target>` and refuses to install when the
  sums are missing or do not match. `--no-verify` is the deliberate override, and
  it says out loud that nothing was checked
- the `.deb` is packaged from that same file, with no strip or relink step in
  between — the packaging test asserts the unpacked payload is byte-identical to
  the binary it was given. Its `Depends` is read from the glibc symbols that
  binary imports, so an old distribution refuses the package instead of
  installing a binary that cannot start. A package downloaded by hand can be
  checked with `sha256sum -c SHA256SUMS --ignore-missing`

What neither can protect you from is the install script itself: `curl … | sh`
trusts the first response. Read it (it is a few hundred lines of POSIX `sh`), run
`sh install.sh --dry-run` first, or install the `.deb` and let `apt` record what
changed.

## What mask guarantees

For a value the session has **detected**:

- it is not written into any output: a quick-masked file, a file of an exported
  working copy, or the text a command prints. The **output gate** re-reads every
  byte mask is about to write, NFKC-normalized and whole-word, against every
  value the session has bound — and every *file name* mask is about to create,
  without the whole-word excuse, because `山田太郎_masked.md` carries the value in
  the name and `_`, `.` and `-` are the neighbours a name has. A hit means the
  masking layer left a real value somewhere, so the output is not written and
  the command exits 1 — reported as a line number (or a placeholder, for a name)
  and a value hash, never as the value. Matching is whole-word in text: a value
  inside a longer word is not a re-mention (`田中` in `田中町`), while a value
  inside a longer *number* is (`090-1234-5678` in `090-1234-56785`)
- it is not written to logs or reports: counts, offsets, line numbers and sha256
  prefixes only. The two exceptions are the operator's own opt-ins —
  `mask check --explain` (raw values on stderr, local only) and the interactive
  confirmation prompt, which prints the value it is asking about because a human
  is about to decide it. Both render it as *text*: every C0 and C1 byte is
  escaped, so a document cannot use an ANSI sequence to redraw the question, set
  the clipboard, or otherwise choose what the operator reads while answering
- the mapping table does not leave the process as plaintext. A quick mask's table
  dies with the process. An exported working copy's table exists on disk only as
  XSalsa20-Poly1305 ciphertext under an argon2id key (256 MiB per attempt), in
  the vault
- in the vault: a wrong passphrase or a tampered blob fails authentication rather
  than half-opening; ten failed passphrases lock the vault, and removing
  `attempts.json` by hand is the only reset. A container refused on its own size
  or KDF cost spends that same budget, and both are bounded before the work is
  paid: a file may ask for at most 1 GiB of argon2 memory and 8 passes, whatever
  its writer wrote. The passphrase has no flag, environment variable or file
  form, so an agent's script cannot supply one; it is held only for a short
  unlock window (60 s) and then zeroized. Turning terminal echo off uses
  `/bin/stty` or `/usr/bin/stty` by absolute path (never `PATH`), and a host
  where that cannot be done is refused rather than reading a passphrase that
  would be displayed

These are enforced structurally and covered by tests, including a canary suite
that asserts known PII is masked across the corpus, and the output-gate tests
that pin "a value that survived masking is not written".

**The trust boundary moved.** In 1.x the interesting boundary was the upstream
API: the leak gate refused a request that still carried a detected value. In 2.0
there is no request. The boundary is now the **artefact** — whatever mask writes
and you hand to a model, an agent or a colleague — and the **judge**, the local
AI that gets a second opinion on ambiguous candidates.

## What mask does not guarantee

- **Undetected values.** A value the detection layer never recognised is not
  protected. This is the known-unknowns boundary; the canary corpus is the
  regression gate, not a proof of completeness. The local judge and the human
  confirmation raise recall on the shapes that are ambiguous; they do not find
  what nothing proposed
- **Values in variant spellings.** The output gate compares NFKC-normalized
  whole words against values the session *detected*. A name written in a way the
  detector never matched is not in the table, so it is not compared either
- **The judge's answer.** A local AI saying "reject" is a second opinion, not a
  proof: the candidate is left unmasked because a judge that is wrong in that
  direction costs a value. If that trade is wrong for your data, leave the judge
  unset — then every ambiguous candidate is masked
- **Judge candidates leave the process.** They go to the endpoint or command you
  configured, carrying the real value and `context_chars` of surrounding text.
  The endpoint is refused at config-load time unless it is on this machine
  (127.0.0.1, ::1, localhost), so `judge.allow_remote = true` is a recorded human
  decision to send those candidates elsewhere. A judge is a local model or a
  local CLI; it is not a cloud API
- **Images.** An image is an opaque channel a text detector cannot read. In an
  export the pixels are never copied. With the `ocr` feature and its model files
  the text inside is read, masked and written as a `.txt` next to it; without
  them the image is excluded and counted. OCR widens the detector's reach, it is
  not a proof that a picture is clean
- **Files the export cannot vouch for.** `mask <src> <dst>` excludes unreadable
  images, non-UTF-8 files and symlinks and says so per file; `--copy-unknown`
  copies a binary verbatim, which is a recorded human choice, not an examination
- **Over-masking.** The conservative layer masks what the detectors could not
  vouch for: a run of kanji before an honorific, a key-shaped string. That can
  mask a word that was never a secret. It is the failure direction this project
  chooses — a needless pseudonym appears in the report and in `mask restore`'s
  output, while a missed value appears nowhere — but it is a real cost to
  readability, and the reported line numbers are how you see it happening
- **A compromised host.** mask runs in the same trust domain as the caller. If
  the machine is compromised, the dictionary, the vault passphrase and the
  plaintext are all reachable
- **The vault on disk.** A copied vault is offline-attackable: the argon2id cost,
  the passphrase strength and the failed-attempt lockout are what bound it. A
  lost passphrase loses the vault by design — there is no recovery code, because
  a recovery path is a second key. Unsealing it once also means the plaintext
  existed in that process's memory
- **The recipient.** Once you hand the masked text to a model, an agent or a
  person, their handling of it is outside mask's control
- **The guard plugin's decisions.** `mask-guard` halts a message that carries raw
  PII (default) or sends its masked text instead. Both rest on the same detector
  as every other entrance, so a paste the detector misses passes as it would
  anywhere else
- **An operator who switches the guards off.** `--allow-agent-host`,
  `judge.allow_remote = true` and `--copy-unknown` are recorded human decisions;
  an agent that runs inside the operator's own terminal session becomes
  indistinguishable from the operator. The guards stop the defaults, not a
  human's deliberate choice
- **An agent told to do operator work, or one that detaches from a terminal.**
  Nothing here distinguishes "the human asked for the table" from "the agent
  decided to". A process that re-parents itself is refused as unproven — the
  walk compares parent and child start times and treats a chain that reaches
  init with no live terminal session in it as reset — and a terminal that
  survived the detachment was inherited, not earned, so it vouches for
  nothing. Any `--allow-agent-host` a human agreed to still passes. `AGENTS.md`
  and `scripts/agent-guard.sh` make the boundary explicit for coding agents
  working in this repository; they are a contract plus a hook, not a sandbox
- **Anything running as your user.** A process with your uid can read your
  dictionary and your vault file if it decides to. Keeping the config out of the
  checkout (`~/.config/mask`, mode 600) raises the cost and closes the accidental
  paths; it is not an isolation boundary. A config file sitting in the working
  directory is refused outright (the refusal names the migration path), because
  a checkout is where an agent writes and a planted config chooses the
  dictionary and the judge command

## AI agents work on the code, not on the vault

`mask` exists to be used *by* agents, so the boundary is drawn around the
operator's seat rather than around the tool: a coding agent may edit, build and
test this repository, and may run `mask check` / `mask audit` on its own text. It
may not open the vault (that is the only way back to the real values), read the
operator's dictionary or config, or loosen a guarantee. That contract lives in
`AGENTS.md` (read by Vibe, Claude Code, Codex and others) and is enforced before
the command runs by `scripts/agent-guard.sh` through Vibe hooks and
`.claude/settings.json` — which load only in a folder the human has marked
trusted, so treat them as the visible half, not the fence.

The guard in the binary does not depend on any cooperation at all: `mask setup`,
`mask setup --vault`, `mask <src> <dst>` and `mask restore` inspect the
environment *and* the parent process chain (`/proc` on Linux), so clearing a
marker variable does not get around them. The chain walk has three outcomes, not
two: an agent ancestor, a chain that reaches a login/init process (a human), and
*unproven* — re-parented to init, a `/proc` entry it cannot read, a chain that
repeats, or a build without `/proc` at all. An unproven origin is refused unless
the process still holds a controlling terminal, which is what a human's shell has
and what a detached process and a harness-driven command do not.

The hook that protects a *coding agent* also refuses to be edited: the guard
script, the Vibe hook configuration and the Claude Code deny list are not
writable by the agent, because one allowed write there rewrites the rules for
every later call — and the weakened guard would still pass its own self-test.
Reading them and running the self-test stay allowed, so the rules can still be
reviewed; applying a change to them is the operator's edit. `.vibe/hooks.toml`
executes the working-tree copy, so the rule guarding that copy is what makes the
arrangement meaningful.

It is still a fence around the defaults, not a sandbox against a same-uid
process that means it: a detached process that keeps a terminal, an
`--allow-agent-host` a human agreed to, and anything running as your user can
still read your vault if it decides to.

## Threat model in one line

mask defends against **accidental disclosure of PII to a model, an agent or a
colleague** — the common case of pasting real names, phone numbers and addresses
into a chat, handing a repository to a coding agent, or sending a document for
review. It is not a defence against a hostile local user, a compromised machine,
or a recipient that misuses what it receives.

## Hardening checklist

- Keep the output gate as it is. There is no `warn` mode and no flag to add one:
  a value that survived masking is a bug you want to see, not a setting
- Keep the judge on this machine. `judge.allow_remote = true` sends candidates —
  real values and their context — off the machine; treat it as a deployment
  decision, not a convenience
- Leave `judge.timeout_seconds` short. A timeout is "ambiguous", which masks, so
  a slow judge costs time and not safety
- Keep the real config and the dictionary in `~/.config/mask`, mode `600`, not in
  a checkout: an agent working in the repository then has to cross a directory
  boundary that agent harnesses refuse by default
- Never commit `mask.toml` or `dictionary.tsv`, and never copy the vault
  directory into a checkout — they are ignored by `.gitignore` for this reason
- Create the vault with a passphrase you can type and cannot recover: there is no
  reset, and a lost passphrase loses every mapping in it
- Keep `session.capacity` at its default unless a run genuinely binds more
  entities; going over fails the command instead of reusing an id, which is the
  safe direction
- Register the names your own documents use (`mask dict add`): the dictionary is
  the exact layer, and the only one that needs no guessing
- Use `mask check --strict` (or `mask audit --strict`) in CI for documents that
  must not leak: a likely miss becomes a failing exit code
- If you let coding agents work in this repository, keep `AGENTS.md`,
  `scripts/agent-guard.sh`, `.vibe/` and `.claude/` in the tree and review any
  change to them — they are the before-the-fact half of this list
- Run `mask setup --check` after any change: it demonstrates masking on a
  synthetic sample and probes the judge once, both without touching your data
