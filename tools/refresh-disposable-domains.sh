#!/usr/bin/env bash
# Refresh libs/ferriskey-domain/src/common/disposable_email_domains.txt from the disposable-email-domains project
# (CC0) at a pinned commit. Usage: tools/refresh-disposable-domains.sh <commit-sha>
# Review `git diff --stat` and spot-check removals before committing.
# Exit codes: 2 usage, 3 download, 4 sanity check.
set -euo pipefail
IFS=$'\n\t'

log() { local IFS=' '; printf '%s level=%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "${*:2}" >&2; }

[[ $# -eq 1 && $1 =~ ^[0-9a-f]{40}$ ]] || { log error msg="usage: $0 <40-hex commit sha>"; exit 2; }
sha=$1
repo=$(cd "$(dirname "$0")/.." && pwd)
out="$repo/libs/ferriskey-domain/src/common/disposable_email_domains.txt"
url="https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/$sha/disposable_email_blocklist.conf"

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

curl -fsSL --max-time 60 -o "$tmp/list.conf" "$url" || { log error msg="download failed" url="$url"; exit 3; }
date=$(curl -fsSL --max-time 30 "https://api.github.com/repos/disposable-email-domains/disposable-email-domains/commits/$sha" \
  | sed -n 's/.*"date": *"\([0-9-]*\)T.*/\1/p' | head -1) || date=unknown

LC_ALL=C tr 'A-Z' 'a-z' <"$tmp/list.conf" | sed 's/[[:space:]]//g' | grep -vE '^(#|$)' | LC_ALL=C sort -u >"$tmp/body"
count=$(wc -l <"$tmp/body" | tr -d ' ')
# A truncated or wrong file must not replace the list: it shrinks the block silently.
if (( count < 5000 )) || grep -qxE 'gmail\.com|outlook\.com|getaster\.now' "$tmp/body"; then
  log error msg="sanity check failed" count="$count"; exit 4
fi

{
  echo "# Disposable / temporary email domains, one per line (lower-case, exact)."
  echo "# Source: https://github.com/disposable-email-domains/disposable-email-domains"
  echo "#   disposable_email_blocklist.conf at commit $sha (${date:-unknown})"
  echo "# Licence: CC0 1.0 Universal (public domain dedication)."
  echo "# Refresh: tools/refresh-disposable-domains.sh <commit>; review the diff before committing."
  cat "$tmp/body"
} >"$out"
log info msg="refreshed" domains="$count" commit="$sha" file="$out"
