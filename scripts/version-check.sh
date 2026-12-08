#!/bin/sh
# version-check — Cargo.toml and CHANGELOG.md must name the same release.
#
# release.yml already refuses a tag that disagrees with Cargo.toml. The gap this
# closes is the other direction: a CHANGELOG announcing 1.1.0 while the manifest
# still says 1.0.1 — published notes for a version nobody can install, and a
# `cargo install` that stays on the old release because nothing was bumped.
#
#   sh scripts/version-check.sh              # check this checkout
#   sh scripts/version-check.sh --self-test  # check the check
set -eu

if [ "${1:-}" = "--self-test" ]; then
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	printf 'version = "1.2.3"\n' >"$tmp/manifest"
	printf '## Unreleased\n\n- something\n\n## 1.2.3 — 2026-12-05\n\n- a release\n' >"$tmp/changelog"
	sh "$0" "$tmp/manifest" "$tmp/changelog" >/dev/null
	printf '## Unreleased\n\n- something\n\n## 1.2.4 — 2026-12-06\n\n- next\n' >"$tmp/changelog"
	if sh "$0" "$tmp/manifest" "$tmp/changelog" >/dev/null 2>&1; then
		echo "version-check: self-test failed: a changelog ahead of the manifest was accepted" >&2
		exit 1
	fi
	printf '## 1.2.3\n' >"$tmp/changelog"
	sh "$0" "$tmp/manifest" "$tmp/changelog" >/dev/null
	echo "version-check: self-test ok"
	exit 0
fi

manifest=${1:-Cargo.toml}
changelog=${2:-CHANGELOG.md}

version=$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "$manifest" | head -n 1)
if [ -z "$version" ]; then
	echo "version-check: no version line in $manifest" >&2
	exit 1
fi

# The first released heading, e.g. `## 1.2.3 — 2026-12-05`. `## Unreleased` is
# skipped on purpose: it is where a change lands before the version exists.
released=$(grep -E '^## [0-9]' "$changelog" | head -n 1 | sed -E 's/^## v?([0-9][^ ]*).*/\1/')
if [ -z "$released" ]; then
	echo "version-check: no released heading (## X.Y.Z) in $changelog" >&2
	exit 1
fi

if [ "$version" != "$released" ]; then
	echo "version-check: $manifest says $version, $changelog's newest release is $released" >&2
	echo "version-check: bump the manifest and add the changelog heading in the same commit" >&2
	exit 1
fi

echo "version-check: $version — manifest and changelog agree"
