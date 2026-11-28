#!/bin/sh
# Compares the Agent's copy of the protocol with the Core's. They must be
# identical except for the go_package option (each repository generates its
# own Go package). Usage: scripts/check-proto-sync.sh <routevpn-core checkout>
set -eu
core=${1:?usage: scripts/check-proto-sync.sh <routevpn-core checkout>}
f=api/proto/routevpn/agent/v1/agent.proto
here=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$core/$f" ] || { echo "check-proto-sync: $core/$f not found" >&2; exit 2; }
if grep -v '^option go_package' "$core/$f" | diff -u - "$(grep -v '^option go_package' "$here/$f" > "$here/.proto-sync.tmp" && echo "$here/.proto-sync.tmp")"; then
  status=0
  echo "check-proto-sync: api/proto matches the Core's"
else
  status=1
  echo "check-proto-sync: api/proto differs from the Core's (above); copy it and run make proto" >&2
fi
rm -f "$here/.proto-sync.tmp"
exit "$status"
