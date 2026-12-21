# The Agent release as a container image (ghcr.io/rtlbd/routevpn-agent-release):
# the files of one release and VERSION in /agent-release, for a Core to
# serve to new nodes (one-command node setup). The Core's `make up` pulls it
# with the registry login it already uses for its own images and copies the
# files out (routevpn-core: AGENT_RELEASE_IMAGE), so a Core host needs neither
# the GitHub CLI nor access to this repository's releases.
#
# Data only: no shell and nothing to run. The build context is dist/ after
# `make dist` and the release workflow's VERSION file; the image holds exactly
# the files SHA256SUMS lists, plus SHA256SUMS and VERSION: the Agent's five
# and, for `install.sh --engine awg` (by hand, or by the Core's one-command
# setup of a fleet node, Core ADR-0048 decision 55), the pinned amneziawg-go
# builds, the engine and baseline units, the helper and the tmpfiles entry
# (deploy/engine.lock, docs/install.md). The files are the
# same for every platform, so the image is built for linux/amd64 and
# linux/arm64 from the same context, without emulation.
FROM scratch
LABEL org.opencontainers.image.title="routevpn-agent-release" \
      org.opencontainers.image.description="RouteVPN Agent release files for a Core's node setup" \
      org.opencontainers.image.source="https://github.com/rtlbd/routevpn-agent"
COPY SHA256SUMS VERSION install.sh routevpn-agent.service routevpn-agent-linux-amd64 routevpn-agent-linux-arm64 \
     amneziawg-go-linux-amd64 amneziawg-go-linux-arm64 routevpn-awg@.service routevpn-netbase.service \
     routevpn-awg-helper.sh routevpn-awg.tmpfiles.conf /agent-release/
