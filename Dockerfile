# The Agent's container image (ghcr.io/rtlbd/routevpn-agent): the release
# binary on distroless/static (CA certificates, the nonroot user, no shell).
#
# The build context is a directory holding routevpn-agent-linux-<arch>:
# dist/ in the release workflow (after `make dist`), the e2e test's work
# directory in CI. There are no build steps, so the arm64 image builds on
# amd64 without emulation, and the image holds exactly the binary that
# SHA256SUMS lists. Running the Agent in Docker: docs/install.md#docker.
FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETARCH
LABEL org.opencontainers.image.title="routevpn-agent" \
      org.opencontainers.image.description="RouteVPN node Agent for 3x-ui (AmneziaWG)" \
      org.opencontainers.image.source="https://github.com/rtlbd/routevpn-agent"
COPY routevpn-agent-linux-${TARGETARCH} /usr/local/bin/routevpn-agent
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/routevpn-agent"]
CMD ["run"]
