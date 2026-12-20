#!/bin/sh
# Checks that deploy/install.sh pins exactly the engine build in
# deploy/engine.lock (S2): every AWG_ENGINE_* line of the lock file appears
# verbatim, once, in install.sh, install.sh has no other AWG_ENGINE_* line,
# and the values are well formed. Run from anywhere; exits non-zero on any
# difference. Used by CI next to shellcheck.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
lock=$dir/engine.lock
inst=$dir/install.sh
fail() { printf 'check-engine-lock: %s\n' "$*" >&2; exit 1; }

[ -f "$lock" ] || fail "missing $lock"
[ -f "$inst" ] || fail "missing $inst"

# The lock file: comments, blank lines and the five keys, each once.
awk '
  /^#/ || /^$/ { next }
  /^AWG_ENGINE_TAG=v[0-9]+\.[0-9]+\.[0-9]+$/ { k["TAG"]++; next }
  /^AWG_ENGINE_COMMIT=[0-9a-f]{40}$/ { k["COMMIT"]++; next }
  /^AWG_ENGINE_GO=go[0-9]+\.[0-9]+(\.[0-9]+)?$/ { k["GO"]++; next }
  /^AWG_ENGINE_SHA256_(amd64|arm64)=[0-9a-f]{64}$/ { split($0, a, "[_=]"); k["SHA_" a[4]]++; next }
  { printf "engine.lock line %d is not a valid entry\n", NR; bad = 1 }
  END {
    n = split("TAG COMMIT GO SHA_amd64 SHA_arm64", want, " ")
    for (i = 1; i <= n; i++) if (k[want[i]] != 1) { printf "engine.lock needs exactly one %s line\n", want[i]; bad = 1 }
    exit bad
  }' "$lock" >&2 || fail "$lock is malformed"

lock_lines=$(grep '^AWG_ENGINE_' "$lock" | LC_ALL=C sort)
inst_lines=$(grep '^AWG_ENGINE_' "$inst" | LC_ALL=C sort)
[ "$lock_lines" = "$inst_lines" ] || {
  printf 'engine.lock:\n%s\ninstall.sh:\n%s\n' "$lock_lines" "$inst_lines" >&2
  fail "install.sh does not pin the build in engine.lock: copy the AWG_ENGINE_* lines over"
}
printf 'install.sh pins %s\n' "$(grep '^AWG_ENGINE_TAG=' "$lock" | cut -d= -f2)"
