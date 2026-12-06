#!/bin/sh
# Optional: a desktop note when a session ends and the guard halted something.
#
# Not enabled by default (the hook entry below is commented out): a notification
# daemon is a property of the desktop, not of this repository. Enable it by
# uncommenting the `halt-notifier` entry in hooks.toml.
#
# It reads the marker mask-guard leaves for the session and prints a one-line
# notice through whatever notifier the host has. It never prints a value: the
# marker carries a reason word and a timestamp.

set -eu

data="${PLUGIN_DATA:-$HOME/.vibe/plugin-data/mask-guard}"
session_id="$(sed -n 's/.*"session_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
[ -n "$session_id" ] || exit 0

marker="$data/sessions/$session_id.json"
[ -f "$marker" ] || exit 0

message="mask-guard: this session was halted (raw PII or a mask command) — review it"

if command -v notify-send >/dev/null 2>&1; then
    notify-send "mask" "$message" || true
elif command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"$message\" with title \"mask\"" >/dev/null 2>&1 || true
fi

exit 0
