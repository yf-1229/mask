# mask-guard — the last net under the vault workflow

A Vibe plugin that keeps two things out of an agent session:

1. **A pasted message that still carries raw PII.** The `pre_agent` tripwire
   runs `mask check --json` over the message (offline, counts only) and, on a
   hit, either halts the message (`halt`, the default) or sends the masked
   text instead and lets the work continue (`deny`).
2. **A `mask` command the agent should not run.** `pre_tool` refuses `mask` in
   a shell command, always — only `mask check` and `mask audit` are open
   (offline, counts only). `mask restore`, `mask setup`, `mask serve` and the
   rest belong to a human's terminal, where the vault passphrase can be typed
   and the agent host guard passes.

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

`policy.toml` in this directory is the default; copy it to
`$PLUGIN_DATA/policy.toml` to override without touching the plugin copy.

```toml
on_violation = "halt"   # "halt" (default) | "deny"
mask_binary = "mask"    # which binary `mask check --json` runs
```

Both modes refuse the item. They differ in what happens next:

| violation | `halt` (default) | `deny` |
|---|---|---|
| the message carries raw PII | the message is blocked and never sent; the turn ends; the human is told | the raw value is blocked and the **masked text** is sent instead, with a note; the turn continues |
| an agent runs `mask …` | refused, the session is flagged for review | refused, the agent gets the reason as a tool error and continues |

`halt` is the fail-closed default. Loosening it to `deny` is a human's
recorded choice in the policy file.

## What it does not do

- It does not mask files — that is `mask <src> <dst>` — and it does not run a
  gateway. Point the harness at a gateway a human started if you want
  conversation-level masking too.
- It is not a sandbox. A same-uid process can still read what the human's user
  can read; SECURITY.md states that boundary for the whole tool.
- It never prints a detected value: it reads the count line from
  `mask check --json` and nothing else. A hit is reported as "2 detected PII
  span(s)", never as the value.
