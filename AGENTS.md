# AGENTS.md — the operator's vault is off limits

This file is a contract for any AI agent (Vibe, Claude Code, Codex, Cursor,
Copilot, …) working in this repository. Read it before your first tool call.

`mask` turns sensitive data into data you can use: it masks what it detects,
keeps the way back in a vault, and writes masked text or a masked working copy.
Since 2.0 there is no relay — no `mask serve`, no proxy, no port, no admin
channel — so the thing an agent must not touch is no longer a running process.
It is the **vault** and the **dictionary**:

> **Work on the code. Never touch the operator's vault, their dictionary, or
> their config. If a task seems to need them, stop and ask the human.**

That is the security boundary this repository exists to defend, and several of
the rules below are enforced by the runtime itself (see
[Guardrails](#guardrails-what-actually-stops-you)).

## Never, without an explicit instruction from the human

| # | Forbidden | Why |
|---|---|---|
| 1 | `mask restore …` | It produces the real values themselves. That is the operator's own seat, on their terminal, with their passphrase. |
| 2 | `mask setup --vault`, `mask setup --vault --import DIR` | Sets the passphrase that is the only way back to every mapping, and seals originals under it. A human's action. |
| 3 | Reading `mask.toml`, `~/.config/mask/mask.toml`, `dictionary.tsv` (including the dictionary subcommands), the vault directory (`vault/`, its `attempts.json` and the sealed table), or any `.env` | They carry the operator's own terms and the sealed table. Reading them is a leak even if you only print the path. If you need to know a setting, read `mask.toml.example` or ask. |
| 4 | Writing, moving, chmod-ing or deleting those files (including `mask dict add`) | Same. Config and dictionary changes are the human's, made in their editor or their shell. |
| 5 | `--allow-agent-host` on a vault command | That is the switch that turns the agent guard off. If the task really needs it, ask the operator to run the command themselves. |
| 6 | Reading another process's environment, memory or command line (`/proc/<pid>/environ`, `pgrep`) to lift a passphrase | The one secret in this design is typed on a terminal. An agent that goes looking for it is the threat the terminal rule exists for. |
| 7 | Weakening a guarantee: `--copy-unknown` on data you did not look at, `judge.allow_remote = true`, disabling NER, editing a test that pins a guarantee | Each is a deliberate trade-off a human makes. Propose the change; do not slip it in. |
| 8 | Deleting or loosening the tests that pin those guarantees (`tests/guard.rs`, `tests/corpus.rs`, the canary corpus, the output-gate cases in `tests/cli.rs` and `tests/export.rs`, `tests/sharing`-era cases now in `src/sealed.rs` and `tests/vault_cli.rs`) | A test that stops asserting a guarantee reads, later, as a guarantee that never existed. |
| 9 | Publishing: `git push`, `cargo publish`, `wrangler deploy`, Docker pushes, publishing releases | The human publishes. You only have to commit |

If a task genuinely requires one of these — "why does `mask restore` say the
passphrase is wrong for me?" — do the part that does not need the secret (read
the code, write a test with a synthetic vault in a temp directory) and ask the
human for the rest.

## Always

- **Build and test freely.** `cargo fmt`, `cargo clippy --all-targets`,
  `cargo test` (add `--features ocr` for the image path). The suite needs no
  config, no network and no vault: it writes its own temp directories and fake
  judges. That is your playground.
- **`mask check` and `mask audit` are yours.** They are local, offline dry runs
  over text you have. Use them to see what mask would do; do not run them over
  the operator's real documents or directory trees without being asked.
- **Read the spec before the code**: `README.md`, `SECURITY.md`, `CHANGELOG.md`,
  `branchead_base_DESIGN.md`, `docs/superpowers/`.
- **Prefer `mask.toml.example`** over any real config when you need to know a
  key name.
- **Keep the fail-closed posture.** When a choice is between availability and
  strictness, this project picks strictness, and says why in a comment. A
  timeout is "ambiguous", an ambiguous candidate is masked, a value that
  survived masking is never written.
- **State the guarantee you changed** in your final message, if you touched
  detection, the output gate, the judge, the vault or config resolution.

## The side of the line that is fine

An agent is a first-class *user* of `mask`, through the CLI it composes itself:

```
agent may:  edit src/, add tests, run cargo test, run `mask check "…"` / `mask audit FILE`
agent must: stop before restore, vault setup, the operator's config or dictionary, and ask
```

The harness half of that — pointing a coding agent's own tooling at masked output,
or running `mask-guard` in front of an agent's prompts — is configuration, not a
command, and lives in `harness/mask-guard/`.

## Guardrails: what actually stops you

Documentation alone would be a wish. Two layers enforce the boundary, and each
one fails closed:

1. **The runtime gate (in the binary).** `mask setup`, `mask setup --vault`,
   `mask <src> <dst>` and `mask restore` refuse to run when the environment — or
   the parent process chain — says an AI agent owns the shell (`VIBE_SESSION`,
   `CLAUDECODE`, `CODEX_SANDBOX`, …, or a `claude` / `codex` / `vibe` ancestor).
   `--allow-agent-host` is the one explicit override, and it is a flag only: the
   `MASK_ALLOW_AGENT_HOST` variable that did the same in 1.x is gone, because a
   variable is the easier thing for a script to set.
2. **Repository guards (this checkout).**
   - `.vibe/hooks.toml` → `scripts/agent-guard.sh`: a `pre_tool` hook in Vibe (and
     Claude Code) that denies the commands and paths in the table above, before
     they run. It matches `mask` as an executable in command position, so working
     in a checkout named `mask` is not mistaken for running the CLI
     (`sh scripts/agent-guard.sh --self-test` runs its cases).
   - `.vibe/config.toml` and `.claude/settings.json`: deny lists for the same
     paths and for the vault commands, so the quiet paths are closed too.
3. **Layout.**
   - The real config and the vault live in `~/.config/mask` — outside this
     checkout, beyond the working directory, where agent harnesses refuse by
     default. `mask.toml` is gitignored and should not exist here.

Two things about the fence you should know rather than discover:

- Clearing your own marker variable does not help. The guard also walks the
  parent process chain (`/proc` on Linux) and looks for the agent that started
  you. An agent can rename a variable; it cannot change who its parent is.
- The repository guards only load in a folder the human has marked *trusted*
  (`.vibe/` sits behind that). When it is not loaded, nothing warns you — the
  runtime gate still applies, and this contract still holds. Do not assume the
  absence of a hook is permission.

Bypassing a guard — rewriting `scripts/agent-guard.py`, unsetting a marker
variable, passing an override flag — is not a clever workaround. It is the
violation the guard exists to prevent. If a guard blocks something you believe
is legitimate, say so and ask; do not route around it.

## Reporting

When a guard stops you, report it plainly: which guard, which command, and what
you were trying to achieve. The human can run it themselves in one line, or
loosen the guard deliberately. Never present a blocked action as done.

---

## 日本語要約

このリポジトリで作業する AI エージェントへの契約です。

- **触ってはいけない**: `mask restore`（実値が出る）、`mask setup --vault`
  （パスフレーズ＝復元の唯一の鍵）、`mask.toml` / `~/.config/mask/mask.toml` /
  `dictionary.tsv` / vault ディレクトリ / `.env` の読み書き
  (`mask dict` も同様)、`--allow-agent-host`、他プロセスの環境やメモリから
  パスフレーズを探すこと、保証を緩める変更、それらを検証しているテストの削除、
  `git push` / `cargo publish` / デプロイ。
- **してよい**: ソースの編集、`cargo fmt` / `clippy` / `test`（自前のテンポラリで
  完結します）、`mask check` / `mask audit`（ネットワークなしのドライラン）、
  エージェント自身の harness 設定（`harness/mask-guard/`）。
- **迷ったら**: 実行せず、人間に「これは vault（復元の鍵）に触りますが、
  実行してよいですか」と確認する。ガードで止められた場合は、どのガードに
  止められたかをそのまま報告する（迂回しない）。
