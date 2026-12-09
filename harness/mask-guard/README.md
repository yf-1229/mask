# mask-guard — the last net under the vault workflow

A Vibe plugin that keeps two things out of an agent session:

1. **A pasted message that still carries raw PII.** The `pre_agent` tripwire
   runs `mask check --json` over the message (offline, counts only) and, on a
   hit, either halts the message (`halt`, the default) or sends the masked
   text instead and lets the work continue (`deny`).
2. **A `mask` command the agent should not run.** `pre_tool` refuses `mask` in
   a shell command, always — only `mask check` and `mask audit` are open
   (offline, counts only). `mask restore`, `mask setup`, an export
   (`mask RAW/ WORK/`) and the rest belong to a human's terminal, where the
   vault passphrase can be typed and the agent host guard passes.

## Install

Copy this directory into a Vibe plugins directory and keep it enabled:

```sh
cp -R harness/mask-guard ~/.vibe/plugins/mask-guard
```

Hooks load from a trusted folder, so the project (or the user's home) must be
trusted for this plugin to run. `python3` is required, as it is for the
repository's own `scripts/agent-guard.sh`; a missing `mask` binary makes the
guard fail closed (the hooks are `strict = true`).

## Policy

`policy.toml` in this directory is the default. The *enforcement* keys
(`on_violation`, `mask_binary`, `allow_env_binary`, `scan_prompt`,
`scan_transcript_on_resume`) are read from this file only — this directory is a
read-only copy inside a session, while `$PLUGIN_DATA` is a directory the governed
agent works in, so an overlay from there could silence the tripwire or point the
scanner at a program that answers "clean". The *bookkeeping* keys (`metrics`,
`transcript_scan_bytes`, `marker_ttl_seconds`) may be overridden by copying this
file to `$PLUGIN_DATA/policy.toml`.

```toml
on_violation = "halt"   # "halt" (default) | "deny"
mask_binary = "mask"    # which binary `mask check --json` runs
metrics = true          # count refusals in $PLUGIN_DATA/stats.json
```

Both modes refuse the item. They differ in what happens next:

| violation | `halt` (default) | `deny` |
|---|---|---|
| the message carries raw PII | the message is blocked and never sent; the turn ends; the human is told | the raw value is blocked and the **masked text** is sent instead, with a note; the turn continues |
| an agent runs `mask …` | refused, the session is flagged for review | refused, the agent gets the reason as a tool error and continues |

`halt` is the fail-closed default. Loosening it to `deny` is a human's
recorded choice in the policy file.

## Metrics

Every refusal and every auto-mask is counted, because a tripwire nobody
measures becomes background noise: either it fires so often that the human
waves it through unread, or it is switched off after one false positive that
nobody could see. `stats.json` in `$PLUGIN_DATA` (next to `sessions/`) is what
makes the answer countable instead of argued about — the same measurement loop
SECURITY.md asks of every fail-closed layer: count the refusals, so a false
positive can be seen and argued with instead of felt.

```json
{"v": 1, "updated_at": 1765000000, "halted_prompts": 3, "auto_masked_prompts": 1,
 "denied_commands": 2, "resumed_scans": 0, "entities": 4, "suspicions": 1}
```

| counter | incremented when |
|---|---|
| `halted_prompts` | `pre_agent` found raw PII and refused the message (`halt`) |
| `auto_masked_prompts` | `pre_agent` found raw PII and sent the masked text instead (`deny`) |
| `denied_commands` | `pre_tool` refused a `mask` command, in either mode |
| `resumed_scans` | a resume/fork transcript rescan found something |
| `entities`, `suspicions` | added from the `mask check --json` counts of every scan that tripped |

Read it as a ratio: `halted_prompts` against `auto_masked_prompts` says which
mode the session is really in, and a tripwire is only worth keeping while a
human still agrees with it. The guard cannot judge that itself, so the file
records the trips and the human counts the ones that were wrong.

**Counts only.** The file holds integers: no detected value, no session id, no
file path, no reason string ever reaches it. That is why it can be read,
copied into a report or shared without spilling what the guard stopped. It is
written atomically (a temp file in the same directory, then a rename) with mode
`0600`, so a crash mid-write leaves the previous counts rather than a truncated
file, and a missing or corrupt file reads as zeros — a broken counter never
turns a decision into a pass. `metrics = false` stops the recording; what the
guard refuses is unchanged.

## What it does not do

- It does not mask files — that is `mask <src> <dst>` (once, with a vault) or
  `mask notes.md` (one-way) — and it never unseals anything. Restoring the
  pseudonyms in an agent's artefacts is `mask restore`, run by a human.
- It is not a sandbox. A same-uid process can still read what the human's user
  can read; SECURITY.md states that boundary for the whole tool.
- It never prints a detected value: it reads the count line from
  `mask check --json` and nothing else. A hit is reported as "2 detected PII
  span(s)", never as the value.
