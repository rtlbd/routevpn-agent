# shellcheck shell=sh disable=SC2034 # sourced: the variables are used by the scripts that source it
# The pinned AmneziaWG sources, in one place (sourced by image.sh,
# build-engine.sh and engine-image.sh; the Makefile reads it too).
#
# amneziawg-go is the engine of the direct AmneziaWG backend (Phase 1 of
# Instant Connect) and the userspace half of the official Linux client in
# the end-to-end test; amneziawg-tools is the client's awg/awg-quick. A tag
# is trusted only together with its commit: every fetch asserts both.
# Changing a pin is an engine upgrade: the whole gate (make test-awg and the
# Debian 13 runbook in docs/testing.md) runs again before it is merged, and
# deploy/engine.lock gets the new sha256 of the release build.
AWG_GO_TAG=v3.1.20261116
AWG_GO_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
AWG_TOOLS_TAG=v3.1.20260812
AWG_TOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
# The Go toolchain every engine build uses (the Agent's, go.mod).
AWG_GO_TOOLCHAIN=go1.27.5
