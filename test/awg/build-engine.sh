#!/bin/sh
# Builds the pinned amneziawg-go (pins.sh) as a static Linux binary, the one
# way every engine binary of this repository is built: the release (make
# dist), the engine test image (engine-image.sh) and the official client's
# image (image.sh).
#
#   test/awg/build-engine.sh OUTDIR [ARCH...]      (default: amd64 arm64)
#
# Writes OUTDIR/amneziawg-go-linux-<arch> for each ARCH and
# OUTDIR/amneziawg-go.version: one line, "<tag> <commit>" (the engine's own
# --version prints 0.0.20250522, not the tag, so it is never used).
#
# The source is the tag, and the tag must be the pinned commit; `go mod
# verify` checks the module cache against go.sum; the build is
# CGO_ENABLED=0 -trimpath -buildvcs=false with the pinned toolchain and
# fixed GOAMD64/GOARM64 levels, so its output depends on the source and the
# toolchain only.
#
# Environment:
#   AWG_GO_SRC   an existing clone to build from instead of fetching (it
#                must be at the pinned commit with no local change)
#   AWG_REPRO=1  build everything a second time, from a second copy of the
#                source at another path and with an empty build cache, and
#                fail unless both builds have the same sha256 (S1)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=test/awg/pins.sh
. "$here/pins.sh"
[ $# -ge 1 ] || { echo "usage: $0 OUTDIR [ARCH...]" >&2; exit 2; }
out=$1
shift
[ $# -gt 0 ] || set -- amd64 arm64
for arch in "$@"; do
  case "$arch" in amd64|arm64) ;; *) echo "build-engine: unsupported architecture $arch" >&2; exit 2 ;; esac
done
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT

fetch() { # directory
  if [ -n "${AWG_GO_SRC:-}" ]; then
    git -c advice.detachedHead=false clone -q --no-hardlinks "$AWG_GO_SRC" "$1" >&2
    git -C "$1" -c advice.detachedHead=false checkout -q "$AWG_GO_COMMIT" >&2
    [ -z "$(git -C "$AWG_GO_SRC" status --porcelain)" ] || { echo "build-engine: $AWG_GO_SRC has local changes" >&2; exit 1; }
  else
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$AWG_GO_TAG" \
      https://github.com/amnezia-vpn/amneziawg-go "$1" >&2
    [ "$(git -C "$1" describe --tags --exact-match HEAD 2>/dev/null)" = "$AWG_GO_TAG" ] ||
      { echo "build-engine: the clone is not at tag $AWG_GO_TAG" >&2; exit 1; }
  fi
  [ "$(git -C "$1" rev-parse HEAD)" = "$AWG_GO_COMMIT" ] ||
    { echo "build-engine: amneziawg-go $AWG_GO_TAG is not commit $AWG_GO_COMMIT" >&2; exit 1; }
}

build() { # source directory, output directory, GOCACHE
  mkdir -p "$2"
  (
    cd "$1"
    export GOTOOLCHAIN="$AWG_GO_TOOLCHAIN" GOFLAGS=-mod=readonly GOWORK=off GO111MODULE=on CGO_ENABLED=0 GOCACHE="$3"
    v=$(go version)
    case "$v" in "go version $AWG_GO_TOOLCHAIN "*) ;; *) echo "build-engine: $v, want $AWG_GO_TOOLCHAIN" >&2; exit 1 ;; esac
    go mod verify >&2
    for arch in $ARCHES; do
      GOOS=linux GOARCH=$arch GOAMD64=v1 GOARM64=v8.0 go build -trimpath -buildvcs=false -o "$2/amneziawg-go-linux-$arch" .
    done
  )
}

ARCHES="$*"
echo "build-engine: amneziawg-go $AWG_GO_TAG ($AWG_GO_COMMIT) with $AWG_GO_TOOLCHAIN for $ARCHES" >&2
fetch "$work/src"
build "$work/src" "$work/a" "$(go env GOCACHE)"
if [ "${AWG_REPRO:-}" = 1 ]; then
  fetch "$work/second/source"
  mkdir -p "$work/cache2"
  build "$work/second/source" "$work/b" "$work/cache2"
  for arch in $ARCHES; do
    a=$(sha256sum < "$work/a/amneziawg-go-linux-$arch" | cut -d' ' -f1)
    b=$(sha256sum < "$work/b/amneziawg-go-linux-$arch" | cut -d' ' -f1)
    [ "$a" = "$b" ] || { echo "build-engine: linux/$arch is not reproducible: $a != $b" >&2; exit 1; }
    echo "build-engine: linux/$arch reproducible: $a" >&2
  done
fi
for arch in $ARCHES; do
  cp "$work/a/amneziawg-go-linux-$arch" "$out/"
  (cd "$out" && sha256sum "amneziawg-go-linux-$arch") >&2
done
printf '%s %s\n' "$AWG_GO_TAG" "$AWG_GO_COMMIT" > "$out/amneziawg-go.version"
