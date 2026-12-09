#!/usr/bin/env python3
"""mask-guard — the last net under the vault workflow.

Two protections, one policy (`on_violation`):

- tripwire (pre_agent): the prompt is scanned by `mask check --json`
  (offline, counts only). Raw PII in a message means a paste that slipped past
  the discipline of masking first.
- command guard (pre_tool): `mask` in a shell command is refused, always.
  Only `mask check` and `mask audit` are allowed: they are offline and print
  counts, never values. `mask restore`, `mask setup` and an export
  (`mask RAW/ WORK/`) belong to a human's terminal.

  "Always" is read from the command's shape, not from its first word: variable
  assignments and wrapper prefixes (`sudo`, `env`, `nice`, `timeout`, `xargs`,
  `stdbuf`, `command`, `time`, `setsid`, `exec`, `nohup`) are skipped together
  with their own options and durations, and a command string a wrapper or a shell
  carries (`bash -c '…'`, `env -S '…'`) is judged as the command it will run.
  A prefix is a prefix, not a way past the allowlist, and the command is read
  from whichever key the tool uses (`command`, `input`, `stdin`, `code`): a shell
  that is already running is fed its command on stdin, so `process_write` and
  `bash_stdin` are judged like `bash`. A command tool whose payload carries no
  command string at all is refused, because a shape this guard does not recognise
  must not read as "nothing to judge".

`on_violation = "halt"` (the default) refuses the item and asks for a human;
`"deny"` refuses it and lets the turn continue, replacing a violating prompt
with its masked text so the work can go on without the raw value.

The guard never prints a detected value: it reads the count line from
`mask check --json` and nothing else.

Each refusal and each auto-mask is also counted in `stats.json` under
PLUGIN_DATA (integers only, mode 0600, `metrics = false` turns it off), so that
"the tripwire fired and a human agreed" is measurable instead of argued about —
the same measurement loop as `leak_false_positives`.

Wire contract: JSON on stdin (a Vibe hook payload), a structured-response
object on stdout, exit 0. A failure exits non-zero, which the hooks escalate to
a denial because they run with `strict = true`.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

POLICY_DEFAULTS = {
    "on_violation": "halt",  # "halt" | "deny"
    "mask_binary": "mask",
    # Honour `MASK_GUARD_MASK_BIN`. That variable belongs to the harness's
    # environment, which the governed agent cannot set; it is how the project's
    # own tests point the guard at a freshly built binary. A deployment that
    # would rather not have the knob sets this to false in its own policy.
    "allow_env_binary": True,
    "scan_prompt": True,
    "scan_transcript_on_resume": True,
    # Count refusals and auto-masks in `stats.json` (counts only).
    "metrics": True,
    # A transcript bigger than this is scanned from the tail: the newest turns
    # are the ones the model is about to read again, and the cost must stay
    # bounded.
    "transcript_scan_bytes": 2_000_000,
    # Markers older than this are pruned (hygiene only; they are keyed by
    # session id, so a stale one can never arm another session).
    "marker_ttl_seconds": 7 * 24 * 3600,
}

#: The keys that decide whether the guard refuses. They are read from the plugin's
#: own copy (`$PLUGIN_ROOT/policy.toml`) and nowhere else: `$PLUGIN_DATA` is a
#: directory the governed agent works in, and an overlay from there could silence
#: the tripwire, stop the prompt being scanned, or point the scanner at a program
#: that answers "clean" to everything.
ENFORCEMENT_KEYS = (
    "on_violation",
    "mask_binary",
    "allow_env_binary",
    "scan_prompt",
    "scan_transcript_on_resume",
)

#: Bookkeeping. A data-directory overlay of these changes what is counted, never
#: what is refused.
DATA_KEYS = ("metrics", "transcript_scan_bytes", "marker_ttl_seconds")

ALLOWED_SUBCOMMANDS = {"check", "audit"}

# The whole of what `stats.json` holds: integers. No value, session id, path or
# reason ever goes in, so the file can be read, copied or shared without
# spilling what the guard stopped.
STATS_VERSION = 1
STATS_COUNTERS = (
    "halted_prompts",
    "auto_masked_prompts",
    "denied_commands",
    "resumed_scans",
    "entities",
    "suspicions",
)

GUARD_WRAPPERS = {
    "command",
    "env",
    "exec",
    "nice",
    "nohup",
    "setsid",
    "stdbuf",
    "sudo",
    "time",
    "timeout",
    "xargs",
}

# Shells that can run the rest of the segment as a command string (`-c`), so
# that `bash -c 'mask restore x'` is judged as the command it is.
GUARD_SHELLS = {"ash", "bash", "dash", "ksh", "sh", "zsh"}

# A shell option that takes the command string: `-c`, `-lc`, `--command`.
SHELL_COMMAND_OPT = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$|^--command$")

# Options that consume the *next* token as their value (`sudo -u root`,
# `nice -n 5`, `timeout -s KILL 30`). Per wrapper, because the letters collide:
# `sudo -p` takes a prompt while `command -p` is a flag, and a wrong entry here
# is a fail-open — it would swallow the `mask` token instead of judging it. An
# option spelled with its value attached (`-n5`, `-oL`, `--user=root`) is one
# token and needs no entry.
WRAPPER_OPTS_WITH_VALUE = {
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "exec": {"-a"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "sudo": {
        "-u",
        "--user",
        "-g",
        "--group",
        "-p",
        "--prompt",
        "-C",
        "--close-from",
        "-h",
        "--host",
        "-r",
        "--role",
        "-t",
        "--type",
        "-U",
        "--other-user",
        "-T",
        "--command-timeout",
        "-R",
        "--chroot",
        "-D",
        "--chdir",
    },
    "time": {"-o", "--output", "-f", "--format"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "xargs": {
        "-a",
        "--arg-file",
        "-d",
        "--delimiter",
        "-E",
        "-I",
        "--replace",
        "-L",
        "--max-lines",
        "-n",
        "--max-args",
        "-P",
        "--max-procs",
        "-s",
        "--max-chars",
        "--process-slot-var",
    },
}

# A `timeout` duration is a positional, not the executable: `timeout 30s mask …`.
DURATION = re.compile(r"\d+(\.\d+)?[smhd]?")

# How deep a `-c`/`-S` command string may nest. Past it the payload is refused
# rather than left unread: a depth limit must not become the way past the guard.
MAX_NESTING = 4

# Shell positions that start a new simple command.
SEPARATORS = re.compile(r"(?:&&|\|\||[;|&\n()]|\$\(|`)")


def plugin_root():
    return os.environ.get("PLUGIN_ROOT") or os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )


def plugin_data():
    root = os.environ.get("PLUGIN_DATA")
    if root:
        return root
    root = os.path.join(
        os.path.expanduser("~"), ".vibe", "plugin-data", "mask-guard"
    )
    os.makedirs(root, exist_ok=True)
    return root


def sessions_dir():
    path = os.path.join(plugin_data(), "sessions")
    os.makedirs(path, exist_ok=True)
    return path


def load_policy():
    policy = dict(POLICY_DEFAULTS)
    root_policy = os.path.join(plugin_root(), "policy.toml")
    # Two passes over the plugin's own file, so that the keys an agent must not
    # reach are decided there and only there.
    _apply_policy_file(policy, root_policy, ENFORCEMENT_KEYS)
    _apply_policy_file(policy, root_policy, DATA_KEYS)
    # Bookkeeping may be overridden where the agent works.
    _apply_policy_file(policy, os.path.join(plugin_data(), "policy.toml"), DATA_KEYS)
    mode = str(policy.get("on_violation", "halt")).strip().lower()
    policy["on_violation"] = mode if mode in {"halt", "deny"} else "halt"
    return policy


def _apply_policy_file(policy, path, keys):
    """Overlay one policy file, for `keys` only."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:  # pragma: no cover - older interpreters
        tomllib = None
    if tomllib is None:  # minimal fallback: key = value lines
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            _apply_policy_line(policy, key.strip(), value.strip(), keys)
        return
    try:
        parsed = tomllib.loads(text)
    except Exception:
        return
    for key, value in parsed.items():
        if key in policy and key in keys:
            policy[key] = value


def _apply_policy_line(policy, key, value, keys):
    if key not in policy or key not in keys:
        return
    if value.lower() in {"true", "false"}:
        policy[key] = value.lower() == "true"
    elif value.isdigit():
        policy[key] = int(value)
    else:
        policy[key] = value.strip("\"'")


def mask_binary():
    """The `mask` the guard scans with: chosen by the policy, then verified.

    A binary that is not there is a refusal, not a reason to skip the scan.
    """
    policy = load_policy()
    override = os.environ.get("MASK_GUARD_MASK_BIN")
    if policy.get("allow_env_binary") and override:
        candidate = override
    else:
        candidate = policy.get("mask_binary", "mask")
    path = candidate if os.path.isabs(candidate) else shutil.which(candidate)
    if not path or not os.path.isfile(path):
        raise GuardError(
            f"the binary this guard scans with is not there ({candidate!r}); "
            "refusing to pass a message through unscanned"
        )
    return path


def scan(text, policy):
    """Run `mask check --json`. Returns (entities, suspicions, masked_text).

    Raises GuardError when the answer cannot be trusted: a guard that cannot
    scan must fail closed, not wave the message through.
    """
    binary = mask_binary()
    try:
        completed = subprocess.run(
            [binary, "check", "--json"],
            input=text,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GuardError(f"cannot run `{binary} check --json`: {error}") from error
    if completed.returncode != 0:
        raise GuardError(f"`{binary} check --json` exited {completed.returncode}")
    line = ""
    for candidate in completed.stderr.splitlines():
        candidate = candidate.strip()
        if candidate.startswith("{"):
            line = candidate
            break
    if not line:
        raise GuardError("`mask check --json` printed no JSON line")
    try:
        parsed = json.loads(line)
        entities = int(parsed.get("entities", 0))
        suspicions = int(parsed.get("suspicions", 0))
    except (ValueError, TypeError) as error:
        raise GuardError(f"cannot parse the mask check JSON: {error}") from error
    return entities, suspicions, completed.stdout.rstrip("\n")


class GuardError(Exception):
    pass


def marker_path(session_id):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id or "unknown")
    return os.path.join(sessions_dir(), safe + ".json")


def arm(session_id, reason):
    try:
        with open(marker_path(session_id), "w", encoding="utf-8") as handle:
            json.dump({"reason": reason, "at": int(time.time())}, handle)
    except OSError:
        pass  # the marker only adds a notice; the refusal itself already ran


def is_armed(session_id):
    path = marker_path(session_id)
    if not os.path.exists(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        age = int(time.time()) - int(data.get("at", 0))
    except (OSError, ValueError, TypeError):
        return False
    return age < int(load_policy()["marker_ttl_seconds"])


def clear_marker(session_id):
    try:
        os.remove(marker_path(session_id))
    except OSError:
        pass


def prune_markers():
    ttl = int(load_policy()["marker_ttl_seconds"])
    now = int(time.time())
    try:
        names = os.listdir(sessions_dir())
    except OSError:
        return
    for name in names:
        path = os.path.join(sessions_dir(), name)
        try:
            if now - int(os.path.getmtime(path)) > ttl:
                os.remove(path)
        except OSError:
            continue


def stats_path():
    return os.path.join(plugin_data(), "stats.json")


def load_stats():
    """Read the counters. Absent, corrupt or foreign data reads as zeros.

    This sits on the decision path, so it never raises: an unreadable counters
    file must not become the error that turns a refusal into a pass.
    """
    stats = {name: 0 for name in STATS_COUNTERS}
    try:
        with open(stats_path(), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return stats
    if not isinstance(data, dict):
        return stats
    for name in STATS_COUNTERS:
        value = data.get(name)
        # `True` is an int in Python; a flag is not a count.
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        stats[name] = value
    return stats


def record(policy, **increments):
    """Add to `stats.json`. Only integers are ever passed in, never a value.

    The file is replaced atomically (a temp file in the same directory, then
    `os.replace`) so a crash mid-write leaves the previous counts intact, and
    it is 0600: these are the guard's numbers, not the session's. Two hooks
    racing each other can lose one increment; a lock on the decision path would
    be the worse trade, since a count is not worth stalling a refusal for.
    """
    if not policy.get("metrics", True):
        return
    temp = None
    try:
        stats = load_stats()
        for name, delta in increments.items():
            if name in stats:
                stats[name] += int(delta)
        payload = {"v": STATS_VERSION, "updated_at": int(time.time())}
        payload.update(stats)
        path = stats_path()
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        handle_fd, temp = tempfile.mkstemp(
            prefix=".stats-", suffix=".tmp", dir=directory
        )
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        os.chmod(temp, 0o600)
        os.replace(temp, path)
        temp = None
    except (OSError, TypeError, ValueError):
        # Counting is an instrument: losing a count must never lose a refusal.
        pass
    finally:
        if temp is not None:
            try:
                os.remove(temp)
            except OSError:
                pass


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.write("\n")


def violation_reason(entities, suspicions):
    parts = []
    if entities:
        parts.append(f"{entities} detected PII span(s)")
    if suspicions:
        parts.append(f"{suspicions} likely miss(es)")
    return " and ".join(parts)


# --- pre_agent: the paste tripwire ------------------------------------------


def handle_pre_agent(payload):
    policy = load_policy()
    if not policy["scan_prompt"]:
        return
    prompt = payload.get("prompt") or ""
    if not prompt.strip():
        return
    entities, suspicions, masked = scan(prompt, policy)
    if entities == 0 and suspicions == 0:
        return
    session_id = payload.get("session_id")
    summary = violation_reason(entities, suspicions)
    arm(session_id, "prompt")
    if policy["on_violation"] == "deny":
        # Refuse the raw value, keep the work: the masked text goes upstream.
        record(
            policy,
            auto_masked_prompts=1,
            entities=entities,
            suspicions=suspicions,
        )
        emit(
            {
                "decision": "allow",
                "system_message": (
                    f"mask-guard: {summary} — replaced with the masked text "
                    "(policy: deny)"
                ),
                "hook_specific_output": {
                    "prompt": masked,
                    "additional_context": (
                        "mask-guard replaced this message with masked text: it "
                        "contained raw PII. The real values are in the vault; "
                        "`mask restore` is a human-only command."
                    ),
                },
            }
        )
        return
    record(policy, halted_prompts=1, entities=entities, suspicions=suspicions)
    emit(
        {
            "decision": "deny",
            "reason": (
                f"the message carries {summary}: mask it first (`mask \"…\"` "
                "or `mask <src> <dst>`), or ask the human to send it"
            ),
            "system_message": (
                "mask-guard halted the message (policy: halt). Press on with "
                "masked text, or switch on_violation = \"deny\" to auto-mask."
            ),
        }
    )


# --- pre_tool: the mask-command guard ---------------------------------------


#: Tool-input keys that carry a command string. `command` is what a shell tool
#: takes; a shell that is already *running* is fed on stdin (`input` for
#: `process_write`, `stdin` for `bash_stdin`), and a sandboxed script arrives as
#: `code`. Reading only `command` meant a mask command written into a live shell
#: was never refused or halted.
COMMAND_KEYS = ("command", "cmd", "script", "input", "stdin", "code")


def command_of(tool_name, tool_input):
    if not isinstance(tool_input, dict):
        return None
    for key in COMMAND_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str):
            return value
    return None


def skip_prefix(words):
    """Where the executable is, plus any command string a wrapper will run.

    Returns `(index, payloads)`: `index` is the token that would be executed
    after the assignments and wrapper arguments, and `payloads` holds the command
    strings a wrapper carries (`env -S "mask …"`), which are judged separately.

    A wrapper is skipped *together with its own arguments*: the token after
    `timeout` is a duration, the token after `nice -n` is the niceness, the token
    after `env -u` is the variable to drop. Treating that token as the executable
    is how `timeout 30 mask restore` and `sudo -u root mask restore` slipped past
    this guard: the option was compared with "mask", found different and dropped.
    """
    payloads = []
    index = 0
    while index < len(words):
        word = words[index]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", word):
            index += 1
            continue
        base = os.path.basename(word)
        if base not in GUARD_WRAPPERS:
            break
        index += 1
        values = WRAPPER_OPTS_WITH_VALUE.get(base, ())
        while index < len(words):
            option = words[index]
            if base == "timeout" and DURATION.fullmatch(option):
                index += 1
                continue
            if option == "--":
                index += 1
                break  # everything after `--` is the command
            if not option.startswith("-") or option == "-":
                break
            index += 1
            if option in values and index < len(words):
                if base == "env" and option in ("-S", "--split-string"):
                    # `env -S "mask dict list"` is a command string, not a value
                    # to drop: the rest of the segment is that string.
                    payloads.append(" ".join(words[index:]))
                    index = len(words)
                else:
                    index += 1  # the option's value, not the executable
    return index, payloads


def unquote(word):
    """Drop the shell quoting around a token: `'mask`, `mask\\"` -> `mask`."""
    return re.sub(r"[\"'\\]", "", word)


def shell_payload(words):
    """The command string a shell wrapper was given (`sh -c 'mask …'`)."""
    for position, word in enumerate(words):
        if SHELL_COMMAND_OPT.match(word) and position + 1 < len(words):
            return " ".join(words[position + 1 :])
    return ""


def nested_invocations(payload, depth):
    """Judge a command string a wrapper or a shell would run itself."""
    if not payload.strip():
        return
    if depth >= MAX_NESTING:
        # Refused rather than left unread: nesting past the bound is not a pass.
        yield "(nested command)"
        return
    yield from mask_invocations(payload, depth + 1)


def mask_invocations(command, depth=0):
    """Yield the subcommand word of every `mask` at a command position."""
    for segment in SEPARATORS.split(command):
        words = segment.split()
        index, payloads = skip_prefix(words)
        for payload in payloads:
            yield from nested_invocations(payload, depth)
        if index >= len(words):
            continue
        executable = os.path.basename(unquote(words[index]))
        if executable in GUARD_SHELLS:
            # `bash -c 'mask dict list'`: the shell runs a command string, so it
            # is judged as one instead of being read as a script name.
            yield from nested_invocations(shell_payload(words[index + 1 :]), depth)
            continue
        if executable != "mask":
            continue
        rest = [unquote(word) for word in words[index + 1 :]]
        subcommand = rest[0] if rest else ""
        yield subcommand


def refuse_command(command):
    """The refused subcommand of `command`, or None when nothing is refused.

    Pure on purpose: the parser is the decision, so the self-test can pin the
    wrapped payloads without a `mask` binary, a policy file or a session.
    """
    for subcommand in mask_invocations(command):
        if subcommand in ALLOWED_SUBCOMMANDS:
            continue
        return subcommand or "(no subcommand)"
    return None


#: Tools that carry a command. `process_write` writes into a shell that is
#: already running and `bash_stdin` feeds one: both run a command without ever
#: naming it in a `command` key.
COMMAND_TOOL = re.compile(
    r"(^|\.)(bash|process_start|process_write|bash_stdin|git_bash|powershell|run_typescript)$"
)


def handle_pre_tool(payload):
    policy = load_policy()
    tool_name = str(payload.get("tool_name") or "")
    if not COMMAND_TOOL.search(tool_name):
        return
    command = command_of(tool_name, payload.get("tool_input") or {})
    if not command:
        # A command tool with no command string is not "nothing to judge": the
        # payload shape changed, and guessing is how a guard stops guarding.
        raise GuardError(
            f"{tool_name} carried no command string to judge, so the call is refused"
        )
    session_id = payload.get("session_id")
    violation = refuse_command(command)
    if violation is None:
        return
    record(policy, denied_commands=1)
    if policy["on_violation"] == "deny":
        emit(
            {
                "decision": "deny",
                "reason": (
                    "mask-guard: `mask` belongs to the human's terminal. Only "
                    "`mask check` and `mask audit` are open to an agent. The "
                    "vault (restore/setup) is not reachable from here."
                ),
                "system_message": "mask-guard denied a mask command (policy: deny)",
            }
        )
        return
    arm(session_id, f"command:{violation}")
    emit(
        {
            "decision": "deny",
            "reason": (
                "mask-guard: a mask command is a human action and this session "
                "is halted for review (policy: halt). Only `mask check` and "
                "`mask audit` are open to an agent."
            ),
            "system_message": (
                "mask-guard halted the session after a mask command. Ask the "
                "human to run it, or set on_violation = \"deny\" to refuse "
                "single calls instead."
            ),
        }
    )


# --- session_start / session_end --------------------------------------------


def transcript_text(payload, policy):
    path = payload.get("transcript_path")
    if not path or not os.path.isfile(path):
        return ""
    limit = int(policy["transcript_scan_bytes"])
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            if size > limit:
                handle.seek(size - limit)
            raw = handle.read()
    except OSError:
        return ""
    return raw.decode("utf-8", errors="replace")


def handle_session_start(payload):
    policy = load_policy()
    source = str(payload.get("source") or "")
    if source not in {"resume", "fork"}:
        return
    if not policy["scan_transcript_on_resume"]:
        return
    text = transcript_text(payload, policy)
    if not text.strip():
        return
    entities, suspicions, _masked = scan(text, policy)
    if entities == 0 and suspicions == 0:
        return
    session_id = payload.get("session_id")
    arm(session_id, "resume")
    summary = violation_reason(entities, suspicions)
    record(policy, resumed_scans=1, entities=entities, suspicions=suspicions)
    emit(
        {
            "system_message": (
                f"mask-guard: this session was opened from history containing "
                f"{summary} — egress discipline applies (no web search, no "
                "connectors, no raw values)"
            ),
            "hook_specific_output": {
                "additional_context": (
                    "mask-guard re-scanned the resumed transcript and found "
                    f"{summary}. Treat this conversation as carrying PII: do not "
                    "send its content to search, retrieval or connector tools, "
                    "and do not invoke mask commands."
                )
            },
        }
    )


def handle_session_end(payload):
    clear_marker(payload.get("session_id"))
    prune_markers()


# --- self-test ---------------------------------------------------------------

#: A `-c` string nested deeper than the parser follows is refused, not skipped.
DEEP_NESTING = "bash -c '" * (MAX_NESTING + 2) + "mask restore" + "'" * (MAX_NESTING + 2)

#: The allowlist is the contract: anything here that resolves to `mask` must be
#: refused whatever prefix it carries.
REFUSED_COMMANDS = [
    "mask restore notes.md",
    "mask setup --vault",
    "mask restore -o out.txt",
    "mask",
    "mask dict list",
    "/usr/bin/mask dict list",
    "./mask dict list",
    "cd /tmp && mask restore notes.md",
    "VAR=1 mask restore notes.md",
    # A wrapper's own arguments must not become the executable.
    "timeout 30 mask dict list",
    "timeout 30s mask restore",
    "timeout -s KILL 30 mask restore",
    "env -i mask dict list",
    "env -u VIBE_SESSION mask setup --vault",
    "env FOO=1 mask dict list",
    "nice -n 5 mask dict list",
    "sudo -u root mask restore",
    "sudo -p 'pw' mask restore",
    "stdbuf -oL mask export out",
    "command -p mask setup",
    "xargs mask dict list",
    "xargs -n 1 mask dict list",
    "setsid -f mask restore",
    "time -p mask dict list",
    "exec mask restore",
    # Stacked prefixes, and a nested shell running a command string.
    "sudo env -i mask restore",
    "timeout 30 nice -n 5 mask restore notes.md",
    "bash -c 'mask dict list'",
    "sh -lc \"mask restore notes.md\"",
    "bash -c 'cd /tmp && mask restore notes.md'",
    "sudo bash -c 'mask dict list'",
    # A command string carried by a wrapper option, not by a value.
    "env -S 'mask dict list'",
    "bash -c 'sh -c \"mask restore\"'",
    "bash -c 'bash -c \"bash -c \\\"bash -c \\\\\\\"mask restore\\\\\\\"\\\"\"'",
    # Nesting past the depth the parser follows is refused, never waved through.
    DEEP_NESTING,
]

ALLOWED_COMMANDS = [
    "mask check '090-1234-5678'",
    "mask audit docs/",
    "ls -l",
    "git status",
    "cargo test --offline",
    "echo mask-guard",
    "xargs -n 1 echo mask",
    "sudo -u root ls",
    "sudo -u root -- ls",
    "timeout 30 cargo test",
    "bash -c 'cargo test'",
    "env -S 'cargo test --offline'",
]


def self_test():
    failures = 0
    for command in ALLOWED_COMMANDS:
        violation = refuse_command(command)
        if violation is not None:
            failures += 1
            print(f"FAIL (should allow) {command!r}: refused as {violation!r}")
    for command in REFUSED_COMMANDS:
        if refuse_command(command) is None:
            failures += 1
            print(f"FAIL (should refuse) {command!r}")
    total = len(ALLOWED_COMMANDS) + len(REFUSED_COMMANDS)
    print(f"{total - failures}/{total} cases behave")
    return 0 if failures == 0 else 1


def main():
    if sys.argv[1:2] == ["--self-test"]:
        return self_test()
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        # strict = true turns this into a denial: a guard that cannot read its
        # payload must not wave the gated action through.
        sys.stderr.write("mask-guard: cannot read the hook payload\n")
        return 2
    try:
        event = payload.get("hook_event_name")
        if event == "pre_agent":
            handle_pre_agent(payload)
        elif event == "pre_tool":
            handle_pre_tool(payload)
        elif event == "session_start":
            handle_session_start(payload)
        elif event == "session_end":
            handle_session_end(payload)
    except GuardError as error:
        sys.stderr.write(f"mask-guard: {error}\n")
        return 2
    except Exception as error:  # noqa: BLE001 - a crash must deny, not pass
        # Anything unforeseen (a payload shape this script did not expect) still
        # has to be an explicit denial: `strict = true` would escalate an
        # uncaught traceback, but that is the harness's fallback, not a decision.
        sys.stderr.write(f"mask-guard: internal error {type(error).__name__}: {error}\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
