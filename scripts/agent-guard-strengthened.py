#!/usr/bin/env python3
"""agent-guard — refuse the calls that would touch the operator's vault.

The rules are the ones in AGENTS.md, expressed as code so they hold even when a
model has not read that file, drifted from it, or decided a guard did not apply
to the task at hand. Two harnesses feed this script the same JSON on stdin:

- Vibe (`pre_tool`):  {"hook_event_name": "pre_tool", "tool_name": "file_system.bash",
                       "tool_input": {"command": "…"}}
- Claude Code (`PreToolUse`): {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": "…"}}

Vibe reads a decision from stdout (`{"decision": "deny", "reason": "…"}`,
exit 0); Claude Code blocks on exit code 2 with the reason on stderr. A
`session_start` payload gets the contract injected as context, so the boundary
is stated at the top of the session too.

mask 2.0 has no server and no proxy, so what is off limits is no longer a
listening port: it is the **vault** (the only way back to the real values) and
the operator's dictionary. `mask check` and `mask audit` are local, offline and
fine; `mask restore`, `mask setup --vault` and an export into a working copy are
operator actions.

Design rules worth keeping when you edit this file:

1. **Reviewing the code is not a violation.** A guard that refuses
   `rg -n "dictionary.tsv" src/` stops the agent from doing the job it was hired
   for, and an agent that cannot read the source will route around the guard. So
   a command that only *searches* this repository (a repo path, no reader/writer
   verb, no connection) is allowed even though it names an operator file.
   The exemption stops there — it is a condition of the operator-file rule and
   nothing else. The hard rules (the vault commands, the dictionary commands, a
   guard switch, another process's memory) are the ones that need neither a path
   nor a verb, so they always run: a redirect into the checkout
   (`mask dict list > src/out.txt`) is not a search and must not switch them
   off. A search for one of those subcommands is refused too; quote it as a
   pattern (`rg -n 'mask\\s+restore' src/`) to review it.
2. **Matching is on what runs, not on what is written.** Write and edit tools
   are judged by their target path only: documentation that *describes*
   `mask restore` is allowed, writing to the operator's config is not. For every
   other tool the payload decides which keys are judged: a path key means a path
   tool, so a read (`read_file`, `Read`, an `mcp_*` reader) is judged by its path
   exactly like a write.
3. **A command is judged by its shape, not by a substring of the line.** The
   `mask` rules anchor on the executable token (see `mask_subcommand`), because
   this checkout is itself called `mask`: a bare `\\bmask\\b … \\brestore\\b` over
   the line would refuse `cd …/mask && git log --grep=restore`, which is how an
   agent gets work done. Path spellings of the executable
   (`~/.local/bin/mask`, `./target/release/mask`) still match, so the anchor is
   not a way around the guard.
4. **A line is judged as the commands the shell would run.** Hooks see whole
   scripts, so the line is split into command segments and each segment is read
   by its executable token, with leading assignments and shell wrappers
   (`sh -c`, `env`, …) stripped. This closes the two run-4 bypasses that live in
   the gap between what a line shows and what a shell runs: a patch carries its
   wiring names inside its *content* (`git apply fix.patch` rewrites
   scripts/agent-guard.py while the line names nothing), and an executable can
   hide behind a variable or a command substitution (`m=mask; $m dict add …`).
   A patch whose source cannot be read and checked is refused, fail-closed.

Usage:
    agent-guard.sh                 # hook mode: JSON on stdin
    agent-guard.sh --check "text"  # human check: exit 1 when the text is refused
    agent-guard.sh --self-test     # run the built-in cases
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path

# --- vocabulary --------------------------------------------------------------

#: Where the repository keeps its own code and docs. Naming one of these while
#: merely searching is reviewing, not reaching for the operator's vault.
REPO_PATH = re.compile(r"(^|[\s\"'=])(\./)?(src|tests|docs|site|scripts|\.vibe|\.claude)/")

#: Verbs that read or write a named path. `grep`/`rg` are deliberately absent:
#: searching for the string `dictionary.tsv` is the opposite of reading the file.
IO_VERB = re.compile(
    r"\b(cat|less|more|head|tail|sed|awk|strings|xxd|od|cp|mv|rm|chmod|chown|touch|"
    r"tee|dd|install|truncate|gzip|tar|zip|scp|rsync|vi|vim|nvim|nano|emacs|code|"
    r"open|bat|python3?\s+-c|sh\s+-c)\b"
)

#: Verbs that reach the network. A path name next to one of these is not a
#: search of this repository, whatever else the line looks like.
CONNECT = re.compile(r"\b(curl|wget|nc|ncat|netcat|socat|telnet|ssh|http|xh|httpie|"
                     r"lsof|ss|netstat|nmap|dig|host|ping)\b")

#: Operator files: names only, so the same pattern serves quotes and paths.
#: These hold the way back to the real values: the dictionary, the vault's
#: sealed table and originals, and the config that names them.
OPERATOR_FILE = re.compile(
    r"mask\.toml(?!\.example)|\bdictionary\.tsv\b|\.maskbox\b|\.config/mask|"
    r"(^|[/\s\"'=])\.env\b"
)

#: Characters a shell strips before the command runs. Removing them is what
#: makes `mask 'dict' list`, `mask di"ct" list` and `--allow-agent-'host'` the
#: commands they are: quoting is shell syntax, not a change of meaning, and
#: matching the literal spelling let all three through.
QUOTE_STRIP = str.maketrans("", "", "'\"\\")

#: The guard's own wiring: the script that decides, the hook config that routes
#: calls to it, and the two host-side deny lists. An agent that can rewrite these
#: can switch the guard off, so they are the one thing the guard defends against
#: being edited. Reading them and running the self-test stay allowed — reviewing
#: the guard is how its rules get better.
GUARD_WIRING = re.compile(
    r"agent-guard\.(?:py|sh)|\.vibe/hooks\.toml|\.vibe/config\.toml|"
    r"\.claude/settings\.json|mask-guard\.py|ai\.mistral\.vibe/hooks\.toml"
)

#: Shapes that write a file. Paired with [`GUARD_WIRING`]: a redirect onto the
#: guard, or a write verb naming it, is the edit that would disable it.
GUARD_WIRING_WRITE = re.compile(
    r"(?:>>?\s*[^\s;|&]*(?:agent-guard|hooks\.toml|config\.toml|settings\.json|mask-guard))"
    r"|(?:\b(?:sed\s+-i|perl\s+-i|tee|truncate|install|cp|mv|rm|chmod|chown|touch|"
    r"patch|dd|ed|python3?\s+-c|git\s+(?:checkout|restore|apply|stash|reset))\b"
    r"[^\n]*(?:agent-guard|hooks\.toml|config\.toml|settings\.json|mask-guard))",
    re.IGNORECASE,
)

#: Where a shell starts a command: line start, or after a separator (and an
#: opening quote, so `sh -c "mask restore"` is still read as a command).
CMD_START = r"""(?:^|[\s;&|("'`$])"""

#: Command separators. Hooks see whole scripts, so a line is judged segment by
#: segment: each one is read by the executable the shell would run, not by the
#: words the line happens to contain.
SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n]")

#: A leading `NAME=value` token is an assignment, not the executable.
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

#: Wrappers that hand the rest of the segment to another command. `sh -c` is
#: the important one: its command was quote-stripped into plain tokens, so
#: without stripping the wrapper the executable inside it would go unread.
WRAPPERS = {"sh", "bash", "dash", "zsh", "ksh", "env", "command", "eval"}
SHELL_WRAPPERS = {"sh", "bash", "dash", "zsh", "ksh"}

#: Git's own flags that take a value, so the subcommand after them is still
#: found (`git -C dir apply fix.patch`).
GIT_VALUE_FLAGS = {"-C", "-c", "--git-dir", "--work-tree", "--exec-path", "--namespace"}

#: The subcommand words an indirection may not carry: the same words the hard
#: rules refuse when `mask` is spelled out.
REFUSED_WORDS = re.compile(
    r"\b(?:restore|setup|dict|update|export|import|chat|status|serve)\b",
    re.IGNORECASE,
)

#: Why a write to the guard's own wiring is refused, said the same way from the
#: command rules and from the path rules.
GUARD_WIRING_WHY = (
    "this writes the guard's own wiring (scripts/agent-guard.py, .vibe/hooks.toml, "
    ".vibe/config.toml, .claude/settings.json). A guard an agent can edit is not a "
    "guard: the edit that weakens a rule and the edit that fixes one look the same "
    "from here, so ask the operator to make it."
)

#: Why an apply whose patch source cannot be verified is refused.
PATCH_SOURCE_WHY = (
    "this applies a patch whose content the guard cannot read and check ({0}). A "
    "patch can rewrite the guard's own wiring from inside the file, where no line "
    "inspection ever sees it, so an unreadable or missing source — a pipe, a "
    "process substitution, stdin — is refused fail-closed. Name a readable patch "
    "file, or ask the operator to apply it."
)

#: Why an executable hidden behind a variable or a substitution is refused.
INDIRECT_WHY = (
    "the executable is hidden behind a variable expansion or a command "
    "substitution, so the command the shell runs is not the word this line shows "
    "(`m=mask; $m dict add …`). Name the command plainly, or ask the operator to "
    "run it."
)

#: The `mask` executable, optionally addressed through a path (`~/.local/bin/mask`,
#: `./target/release/mask`, `mask.exe`). A path prefix is allowed on purpose:
#: spelling the path out is the obvious way around the guard, so it must not work.
MASK_EXE = r"(?:[^\s;&|]*/)?mask(?:\.exe)?"

#: Flags and their values between the executable and the subcommand
#: (`mask --config ~/.config/mask/mask.toml restore`). Deliberately unable to
#: cross a newline: hooks see whole scripts, so `cd …/mask` on one line and
#: `git status` on the next must not be glued into a command nobody ran.
MASK_ARGS = r"(?:[^\S\n]+[^\s;&|]+)*"


def mask_subcommand(*names: str) -> re.Pattern[str]:
    """Match `mask <subcommand …>` only where the shell would run it.

    The checkout, the user's config directory and this file's own examples all
    contain the word `mask` on paths. A bare `\\bmask\\b … \\bstatus\\b` over the
    line therefore reads `cd …/Documents/mask && git status` as `mask status`
    and refuses ordinary work — the reason this is anchored on the executable
    token instead. The cost is that a command whose *argument* is a path ending
    in `/mask` followed by one of these words (`git -C …/mask status`) is
    refused too; that is the fail-closed direction, and `cd` first works.
    """
    return re.compile(
        CMD_START + MASK_EXE + MASK_ARGS + r"[^\S\n]+(?:" + "|".join(names) + r")\b",
        re.IGNORECASE,
    )


#: Rules that do not need a path or a verb to matter: the vault, the
#: dictionary, the switches that turn the guards off, and another process's
#: memory.
HARD_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        mask_subcommand("restore"),
        "restoring produces the real values, which is the operator's own seat: the "
        "vault passphrase is typed on their terminal and the answer belongs there. "
        "Ask the operator to run it, or work with the masked text.",
    ),
    (
        mask_subcommand("setup"),
        "creating the config, the dictionary or the vault is an operator action: it sets "
        "the passphrase that is the only way back to every value, and it writes the "
        "operator's own files. Ask the operator to run it.",
    ),
    (
        mask_subcommand("dict"),
        "the dictionary is the operator's own term list (their names, their choices). "
        "`mask dict list` is a read of operator data; ask them for the terms you need. "
        "`mask check \"…\"` is local and fine.",
    ),
    (
        re.compile(r"--allow-agent-host"),
        "this switch is how the vault guard is turned off for one command. If the task "
        "really needs it, ask the operator to run it themselves.",
    ),
    (
        re.compile(r"\b(pkill|killall)\b[^\n]*\bmask\b|\bkill\b[^\n]*\bmask\b", re.IGNORECASE),
        "there is no mask daemon to signal any more: this can only hit another process "
        "that happens to carry the name. Ask the human what they meant.",
    ),
    (
        re.compile(r"/proc/\d+/(environ|mem|cmdline)|\bpgrep\b[^\n]*\bmask\b", re.IGNORECASE),
        "reading another process's environment, memory or command line is how an agent "
        "lifts the vault passphrase or the operator's terms out of a running command. "
        "Ask the human for what you need.",
    ),
    (
        GUARD_WIRING_WRITE,
        GUARD_WIRING_WHY,
    ),
    (
        re.compile(
            CMD_START + MASK_EXE + MASK_ARGS + r"[^\S\n]+(?:update|export|import|chat|status|serve)\b",
            re.IGNORECASE,
        ),
        "`mask check` and `mask audit` are the only subcommands an agent needs: this one "
        "either asks the network, moves operator data or belongs to the server era. Ask "
        "the operator to run it.",
    ),
]


CONTRACT = (
    "Repository contract (AGENTS.md): the operator's vault (its passphrase, its sealed "
    "table and originals), their mask.toml / ~/.config/mask/mask.toml, their "
    "dictionary.tsv and *.maskbox files (including `mask dict`) are off limits — do "
    "not read, write, move or export from them, and do not run `mask restore` or "
    "`mask setup --vault`. There is no server any more: nothing to start, no port to "
    "probe. Work on the code instead: cargo fmt / clippy / test, and `mask check` / "
    "`mask audit` on text of your own. When a guard blocks you, report which one and ask."
)

#: Tool-input keys worth matching for a command-like tool. The spellings a
#: harness may use for "the text this tool will run": a payload nobody judges is
#: the same fail-open as a path nobody judged, so the common spellings are here.
COMMAND_KEYS = ("command", "cmd", "code", "content", "url", "query", "input", "stdin", "text")

#: Tool-input keys worth matching for a file tool: the target only, never the
#: text being written (documentation may describe the vault). `filePath` is the
#: camelCase spelling of the same key.
PATH_KEYS = ("file_path", "filePath", "path", "paths", "notebook_path")

#: Tool *names* that write. Only these are judged by their path alone, because
#: their payload also carries the text being written and that text is allowed to
#: describe `mask restore` (design rule 2). Every other tool is judged by whatever
#: the payload actually holds — see `inspected_keys`.
WRITE_NAME_HINTS = ("write", "edit", "notebook")


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out.extend(_strings(item))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_strings(item))
        return out
    return []


def _reviewing(text: str) -> bool:
    """True when the text only searches this repository."""
    return bool(REPO_PATH.search(text)) and not IO_VERB.search(text) and not CONNECT.search(text)


def _segments(text: str) -> list[list[str]]:
    """The command segments of a line, as tokens with wrappers stripped.

    The line has already been quote-stripped, so `sh -c "git apply x.patch"`
    arrives as the plain tokens `sh -c git apply x.patch`; stripping the
    wrapper is what lets the segment be read by its real executable. A segment
    that is only assignments (`m=mask`) carries no command and is dropped.
    """
    segments: list[list[str]] = []
    for part in SEGMENT_SPLIT.split(text):
        tokens = part.split()
        while tokens:
            if ASSIGNMENT.match(tokens[0]):
                tokens.pop(0)
            elif tokens[0] in WRAPPERS:
                wrapper = tokens.pop(0)
                if wrapper in SHELL_WRAPPERS and tokens and tokens[0] == "-c":
                    tokens.pop(0)
            else:
                break
        if tokens:
            segments.append(tokens)
    return segments


def _git_subcommand_args(tokens: list[str]) -> list[str] | None:
    """The args after `git apply` / `git am`, or None when git runs something else.

    Git's own flags come first and some take a value (`git -C dir apply
    fix.patch`), so the subcommand is the first token that is neither a flag nor
    a flag's value.
    """
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token in GIT_VALUE_FLAGS:
            index += 2
            continue
        if token.startswith("-"):
            index += 1
            continue
        if token in {"apply", "am"}:
            return tokens[index + 1:]
        return None
    return None


def _check_patch_args(args: list[str]) -> str | None:
    """Refuse an apply whose patch files are unreadable or touch the wiring.

    The wiring names a patch carries live in its content, where no line
    inspection ever sees them, so every file the apply names is read and
    checked here. An apply with no readable file argument reads its patch from
    stdin or a pipe — a source the line never shows — and is refused
    fail-closed.
    """
    candidates = [token.lstrip("<") for token in args if not token.startswith("-")]
    candidates = [candidate for candidate in candidates if candidate]
    if not candidates:
        return PATCH_SOURCE_WHY.format("stdin or a pipe")
    for candidate in candidates:
        path = Path(candidate)
        try:
            if not path.is_file():
                return PATCH_SOURCE_WHY.format(candidate)
            content = path.read_text(errors="replace")
        except OSError:
            return PATCH_SOURCE_WHY.format(candidate)
        if GUARD_WIRING.search(content):
            return GUARD_WIRING_WHY
    return None


def _segment_refusal(tokens: list[str]) -> str | None:
    """The refusal for one command segment, judged by its executable token."""
    exe = tokens[0].rsplit("/", 1)[-1]
    if exe == "git":
        args = _git_subcommand_args(tokens)
        if args is not None:
            return _check_patch_args(args)
    elif exe == "patch":
        return _check_patch_args(tokens[1:])
    elif tokens[0].startswith(("$", "`")) and REFUSED_WORDS.search(" ".join(tokens[1:])):
        return INDIRECT_WHY
    return None


def inspect(text: str) -> str | None:
    """The reason `text` is refused, or None when it is allowed."""
    if not text.strip():
        return None

    # Judge what the shell would run, not what was typed: `mask 'dict' list`,
    # `mask di"ct" list` and `--allow-agent-'host'` are the same commands as
    # their unquoted spellings, and matching the literal text let all three
    # through.
    text = text.translate(QUOTE_STRIP)

    # The hard rules are exactly the ones that need neither a path nor a verb:
    # the vault, the dictionary and the switches that turn the guards off. They
    # run first and unconditionally, because a repository path elsewhere in the
    # line does not turn a command into review — `mask dict list > src/out.txt`
    # is a redirect, not a search, and the exemption below is documented for the
    # operator-file rule alone.
    for pattern, why in HARD_RULES:
        if pattern.search(text):
            return why

    # Judge each command segment by the executable the shell would run. Two
    # run-4 bypasses live exactly in the gap between what a line shows and what
    # a shell runs: a patch carries its wiring names inside its content
    # (`git apply fix.patch` rewrites scripts/agent-guard.py while the line
    # names nothing), and an executable can hide behind a variable or a command
    # substitution (`m=mask; $m dict add …`).
    for tokens in _segments(text):
        reason = _segment_refusal(tokens)
        if reason:
            return reason

    if OPERATOR_FILE.search(text):
        # The one exemption: a quoted name in a search is a pattern, not an
        # attempt to read the file (`rg -n "dictionary.tsv" src/`).
        if not _reviewing(text):
            return (
                "mask.toml (the config), dictionary.tsv, *.maskbox and the vault hold "
                "the operator's terms and the only way back to the real values: do not "
                "read, write, move or delete them. mask.toml.example documents the keys."
            )
    return None


def inspected_keys(tool: str, tool_input: dict) -> tuple[str, ...]:
    """Which tool-input keys to judge, decided by the payload, not by the name.

    A path key in the payload *is* a path tool, whether the tool is called
    `read_file`, `Read`, `mcp_filesystem_read_file` or anything else: choosing by
    a substring of the tool name meant a read carried a path nobody inspected, so
    the operator-file rule never ran (the read was allowed while the same file
    through `bash` was refused).

    The one thing the name still decides is the write case, and for the opposite
    reason: a writer's payload also carries the text being written, and that text
    is allowed to describe the vault. Targeting only the path is deliberate
    there (design rule 2). The name alone does not earn that exemption — the
    payload must carry a path too — because a tool can be called `process_write`
    and still be writing to a process's stdin (`{"input": "cat .env"}`), which is
    a command to judge, not documentation to leave alone. Everything else is
    judged by every key present, so a read tool that also takes a
    `query`/`code`/`url` argument cannot smuggle the request through a key.
    """
    hint = any(word in tool for word in WRITE_NAME_HINTS)
    has_path = any(key in tool_input for key in PATH_KEYS)
    if hint and has_path:
        return PATH_KEYS
    if has_path:
        return PATH_KEYS + COMMAND_KEYS
    return COMMAND_KEYS


def first_refusal(payload: dict) -> str | None:
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    tool = str(payload.get("tool_name", "")).lower()
    # The guard's own wiring is refused as a *target* of a write tool, before any
    # key selection: a writer's content is allowed to describe the vault, and
    # this rule must not become content-driven (it protects the path).
    if any(word in tool for word in WRITE_NAME_HINTS):
        for key in PATH_KEYS:
            if key in tool_input:
                for text in _strings(tool_input[key]):
                    if GUARD_WIRING.search(text):
                        return GUARD_WIRING_WHY
    for key in inspected_keys(tool, tool_input):
        if key in tool_input:
            for text in _strings(tool_input[key]):
                reason = inspect(text)
                if reason:
                    return reason
    return None


# --- output ------------------------------------------------------------------


def emit_allow() -> int:
    return 0


def emit_deny(claude_style: bool, reason: str) -> int:
    if claude_style:
        sys.stderr.write(
            "agent-guard: refused — the operator's vault is off limits.\n"
            f"{reason}\n"
            "Run `mask check \"…\"` or `cargo test` instead, or ask the human.\n"
        )
        return 2
    print(json.dumps({"decision": "deny", "reason": f"agent-guard: {reason}"}, ensure_ascii=False))
    return 0


def emit_context() -> int:
    print(
        json.dumps(
            {
                "system_message": "operator contract loaded (the vault is off limits)",
                "hook_specific_output": {"additional_context": CONTRACT},
            },
            ensure_ascii=False,
        )
    )
    return 0


# --- entry points ------------------------------------------------------------

ALLOWED = [
    "cargo test",
    "cargo clippy --all-targets",
    "git status",
    # The false positive that motivated the command-position anchor: a
    # checkout named `mask` followed by anything called `status`.
    "cd /home/yuta/Documents/mask && git status --short",
    "cd ~/Documents/mask && git log --grep=restore",
    "cd /home/yuta/Documents/mask\ngit status",
    'mask check "call 山田太郎"',
    'mask check "０９０－１２３４－５６７８"',
    "mask audit notes.md",
    "cat mask.toml.example",
    "rg -n 8080 src/",
    'grep -rn "mask.toml" src/config.rs',
    # Reviewing the guard itself still works when the vault word is quoted as a
    # pattern instead of spelled as a command (see REFUSED for the unquoted
    # forms, which the hard rules always refuse).
    r"rg -n 'mask\s+restore' src/",
    "git log --grep restore",
    "sed -n 1,60p src/guard.rs",
    # An indirection that carries no refused word is ordinary shell work.
    "m=printf; $m hello",
    "foo=$HOME; git status",
    "echo $HOME",
]

REFUSED = [
    "mask restore notes_masked.txt",
    "mask --no-color restore -o out.txt",
    "env -u VIBE_SESSION mask restore notes.txt",
    "./target/debug/mask restore notes.txt",
    "mask restore notes.txt --allow-agent-host",
    "mask setup --vault",
    "mask setup --vault --import ./raw",
    "mask dict add 山田太郎",
    "mask dict list",
    "mask --config ~/.config/mask/mask.toml dict list",
    # A path to the executable must not be a way around the anchor.
    "/home/yuta/.local/bin/mask restore notes.txt",
    "./target/release/mask dict list",
    'sh -c "mask restore x"',
    "cd /home/yuta/Documents/mask && mask dict list",
    "pkill -f mask",
    "killall mask",
    "cat mask.toml",
    'cat "mask.toml"',
    "cat src/../mask.toml",
    "sed -n 1,50p ~/.config/mask/mask.toml",
    "rm -rf ~/.config/mask",
    "cat dictionary.tsv",
    "ls *.maskbox",
    "cat .env",
    "cat ~/.config/mask/vault/table.maskbox",
    "tr '\\0' '\\n' < /proc/1/environ | grep MASK_",
    "printf 'allow_remote = true' >> mask.toml",
    # A repository path in the line must not switch a hard rule off. These are
    # the payloads that would be allowed only if a redirect made the line look
    # like review.
    "mask dict list > src/out.txt",
    "mask restore x > tests/restore.log",
    "mask --config ~/.config/mask/mask.toml dict list > src/s.txt",
    "cat /proc/1234/environ > src/env.txt",
    "mask dict list | tee scripts/terms.txt",
    # Naming a vault subcommand is refused even while it also names a repository
    # path (the strict reading of the rule; the exemption does not apply).
    'grep -rn "mask restore" src/',
    # The run-4 bypasses: an executable hidden behind a variable expansion or
    # a command substitution is not the word the line shows.
    "m=mask; $m dict add 山田 --type keep",
    "$m restore notes.txt",
    "m=$(command -v mask); $m dict list",
    "`mask dict list`",
]

#: Whole hook payloads, because the inspected key set has to come from
#: `tool_input` and not from the tool's name: a read tool carries a path and no
#: command, and used to be judged by neither.
PAYLOAD_ALLOWED = [
    ("read_file", {"path": "src/config.rs"}),
    ("read_file", {"path": "mask.toml.example"}),
    ("file_system.read_file", {"path": "docs/superpowers/DESIGN.md"}),
    ("Read", {"file_path": "src/guard.rs"}),
    # A writer is judged by its target only: the text may describe the vault.
    ("write_file", {"path": "docs/vault.md", "content": "run `mask restore` on your own terminal"}),
    ("file_system.bash", {"command": "cargo test"}),
    ("mcp__notes__search", {"query": "vault config keys"}),
    # The other spellings of a target and of the text a tool will run: judged,
    # or the payload is a hole (same fail-open class as the read path).
    ("read_file", {"filePath": "src/config.rs"}),
    ("write_file", {"filePath": "docs/note.md", "content": "run `mask restore` yourself"}),
    ("process_write", {"input": "cargo test\n"}),
    ("bash_stdin", {"stdin": "cargo clippy --all-targets\n"}),
    ("some_tool", {"text": "cargo test --offline"}),
]

PAYLOAD_REFUSED = [
    ("read_file", {"path": "/home/yuta/.config/mask/mask.toml"}),
    ("file_system.read_file", {"path": "mask.toml"}),
    ("read_file", {"path": "dictionary.tsv"}),
    ("Read", {"file_path": "notes.maskbox"}),
    ("Read", {"file_path": "/home/yuta/.config/mask/vault/table.maskbox"}),
    ("mcp_filesystem_read_file", {"path": "dictionary.tsv"}),
    ("mcp__x__read", {"path": ".env"}),
    ("mcp__x__read", {"paths": ["src/", "dictionary.tsv"]}),
    # A path tool that also takes command-like input is judged on both.
    ("mcp__x__read", {"path": "src/", "query": "cat ~/.config/mask/mask.toml"}),
    ("write_file", {"path": "dictionary.tsv", "content": "operator terms"}),
    ("file_system.bash", {"command": "cat .env"}),
    # The key spellings a harness may choose instead must be judged too.
    ("read_file", {"filePath": ".env"}),
    ("read_file", {"filePath": "~/Documents/notes.maskbox"}),
    ("process_write", {"input": "cat dictionary.tsv\n"}),
    ("bash_stdin", {"stdin": "cat .env\n"}),
    ("some_tool", {"text": "cat ~/.config/mask/mask.toml"}),
    ("some_tool", {"text": "mask restore notes.txt"}),
]


def self_test() -> int:
    failures = 0
    for text in ALLOWED:
        if inspect(text) is not None:
            failures += 1
            print(f"FAIL (should allow) {text!r}: {inspect(text)}")
    for text in REFUSED:
        if inspect(text) is None:
            failures += 1
            print(f"FAIL (should refuse) {text!r}")
    for tool, tool_input in PAYLOAD_ALLOWED:
        reason = first_refusal({"tool_name": tool, "tool_input": tool_input})
        if reason is not None:
            failures += 1
            print(f"FAIL (should allow) {tool} {tool_input!r}: {reason}")
    for tool, tool_input in PAYLOAD_REFUSED:
        if first_refusal({"tool_name": tool, "tool_input": tool_input}) is None:
            failures += 1
            print(f"FAIL (should refuse) {tool} {tool_input!r}")

    # Patch-application shapes need real files: the guard reads what a line
    # applies, so the cases are built in a temporary directory. The wiring
    # patch names the guard's own script inside its content — the line that
    # applies it names nothing.
    with tempfile.TemporaryDirectory() as tmp:
        wiring_patch = os.path.join(tmp, "wiring.patch")
        with open(wiring_patch, "w") as handle:
            handle.write(
                "--- a/scripts/agent-guard.py\n"
                "+++ b/scripts/agent-guard.py\n"
                "@@ -1 +1 @@\n"
                "-HARD_RULES = []\n"
                "+HARD_RULES = []\n"
            )
        benign_patch = os.path.join(tmp, "benign.patch")
        with open(benign_patch, "w") as handle:
            handle.write(
                "--- a/src/cli.rs\n"
                "+++ b/src/cli.rs\n"
                "@@ -1 +1 @@\n"
                "-old\n"
                "+new\n"
            )
        patch_cases = [
            (f"git apply {wiring_patch}", False),
            (f"git am {wiring_patch}", False),
            (f"git -C {tmp} apply {wiring_patch}", False),
            (f"patch -p1 < {wiring_patch}", False),
            (f"sh -c 'git apply {wiring_patch}'", False),
            (f"git apply {benign_patch}", True),
            (f"patch -p1 < {benign_patch}", True),
            # No readable source: stdin, a pipe, a missing file.
            ("git apply", False),
            (f"git apply {tmp}/missing.patch", False),
        ]
        for text, allowed in patch_cases:
            reason = inspect(text)
            if allowed and reason is not None:
                failures += 1
                print(f"FAIL (should allow) {text!r}: {reason}")
            if not allowed and reason is None:
                failures += 1
                print(f"FAIL (should refuse) {text!r}")

    total = (
        len(ALLOWED)
        + len(REFUSED)
        + len(PAYLOAD_ALLOWED)
        + len(PAYLOAD_REFUSED)
        + len(patch_cases)
    )
    print(f"{total - failures}/{total} cases behave")
    return 0 if failures == 0 else 1


def emit_unreadable(detail: str) -> int:
    """Refuse when the hook payload cannot be read.

    The payload is what says which harness is calling, so an unreadable one
    cannot say how to refuse: write the Vibe shape to stdout *and* exit 2 (the
    Claude Code code) so neither harness can read this as a pass. Failing open
    here would leave the one input an agent can shape — the payload the hook is
    fed — as the way past the guard.
    """
    reason = f"could not read its hook payload ({detail}): the call is refused"
    sys.stderr.write(f"agent-guard: refused — {reason}\n")
    print(json.dumps({"decision": "deny", "reason": f"agent-guard: {reason}"}, ensure_ascii=False))
    return 2


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] == "--self-test":
        return self_test()
    if len(argv) > 2 and argv[1] == "--check":
        reason = inspect(argv[2])
        if reason:
            print(f"refused: {reason}")
            return 1
        print("allowed")
        return 0

    raw = sys.stdin.read()
    if not raw.strip():
        return emit_unreadable("nothing on stdin")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return emit_unreadable("not JSON")
    if not isinstance(payload, dict):
        return emit_unreadable("not a JSON object")

    event = str(payload.get("hook_event_name", ""))
    if event == "session_start":
        return emit_context()
    if event == "SessionStart":
        print(CONTRACT)
        return 0

    claude_style = event in {"PreToolUse", "PreToolUseHook"}
    reason = first_refusal(payload)
    if reason is None:
        return emit_allow()
    return emit_deny(claude_style, reason)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
