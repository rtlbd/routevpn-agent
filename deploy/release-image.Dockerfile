# The Agent release as a container image (ghcr.io/rtlbd/routevpn-agent-release):
# the five files of one release and VERSION in /agent-release, for a Core to
# serve to new nodes (one-command node setup). The Core's `make up` pulls it
# with the registry login it already uses for its own images and copies the
# files out (routevpn-core: AGENT_RELEASE_IMAGE), so a Core host needs neither
# the GitHub CLI nor access to this repository's releases.
#
# Data only: no shell and nothing to run. The build context is dist/ after
# `make dist` and the release workflow's VERSION file; the image holds exactly
# the files SHA256SUMS lists, plus SHA256SUMS and VERSION. The files are the
# same for every platform, so the image is built for linux/amd64 and
# linux/arm64 from the same context, without emulation.
FROM scratch
LABEL org.opencontainers.image.title="routevpn-agent-release" \
      org.opencontainers.image.description="RouteVPN Agent release files for a Core's node setup" \
      org.opencontainers.image.source="https://github.com/rtlbd/routevpn-agent"
COPY SHA256SUMS VERSION install.sh routevpn-agent.service routevpn-agent-linux-amd64 routevpn-agent-linux-arm64 /agent-release/
