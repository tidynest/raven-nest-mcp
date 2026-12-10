# Multi-stage: build the server on debian, run it on Kali (which already packages
# 20 of the 22 wrapped tools as apt packages - far less upkeep than hand-building
# the Go/Rust tools on debian-slim).
#
# NOTE: COPY . . busts the cargo layer on any source change, so each release
# does a full compile. Fine for a tag-triggered build; add cargo-chef only if the
# image build time actually hurts.

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin raven-server

# katana + dalfox are NOT in the Kali apt repo (verified against pkg.kali.org) -
# build them in a throwaway Go stage so the toolchain stays out of the runtime image.
# Pinned to the versions the 0.4.3 image shipped, so the parsers see the output
# they were tested against. Bump on purpose and rerun the harness.
FROM golang:1-bookworm AS gobuild
ARG KATANA_VERSION=v1.8.0
ARG DALFOX_VERSION=v2.13.1
RUN go install github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION} \
    && go install github.com/hahwul/dalfox/v2@${DALFOX_VERSION}

FROM kalilinux/kali-rolling AS runtime
ENV DEBIAN_FRONTEND=noninteractive
# 20 apt tools + iputils-ping (ping_target) + git (gitleaks history scans, about
# 57 MB) + CA roots (raven-server verifies TLS with rustls against the system
# store and links no SSL library). katana/dalfox
# come from the Go stage. MSF excluded - roughly doubles image size (see
# distribution plan); ship a ':full' tag if wanted.
#
# Kali packages ProjectDiscovery httpx as `httpx-toolkit` because python3-httpx
# (an apt dependency of other tools here) owns `/usr/bin/httpx`. The server calls
# `httpx`, so symlink the PD binary into /usr/local/bin, which precedes /usr/bin
# on PATH - keeps the server's command name portable across non-Kali installs.
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap masscan nuclei nikto sqlmap hydra john ffuf feroxbuster wpscan \
    whatweb subfinder httpx-toolkit dnsx dnsrecon \
    enum4linux-ng netexec gitleaks trufflehog testssl.sh \
    iputils-ping git ca-certificates libcap2-bin \
    && ln -sf /usr/bin/httpx-toolkit /usr/local/bin/httpx \
    && setcap cap_net_raw,cap_net_bind_service+eip /usr/lib/nmap/nmap \
    && setcap cap_net_raw+eip /usr/bin/masscan \
    && rm -rf /var/lib/apt/lists/*

# Dedicated non-root runtime user (fixed uid, no --system: 10001 is outside the
# SYS_UID_MAX range so --system would warn on every build). The server needs no
# privilege for its own state (it creates its output dir 0700 on startup).
#
# Raw sockets: a non-root process in a container holds no capabilities, so
# --cap-add does nothing for this user. nmap and masscan therefore carry file
# capabilities, set with setcap in the apt layer above. Kali's /usr/bin/nmap
# wrapper runs /usr/lib/nmap/nmap --privileged for any non-root user, so
# without them nmap quits on every scan type.
#
# Only NET_RAW (and NET_BIND_SERVICE for nmap) is granted, both of which are in
# Docker's default capability set. Do NOT add NET_ADMIN here: a binary whose
# file capabilities are not all available to the container fails to exec at
# all, so nmap would stop working unless every user passed --cap-add=NET_ADMIN.
# For the same reason both tools fail under --cap-drop=NET_RAW, and they lose
# raw sockets under --security-opt no-new-privileges.
#
# The server's built-in config defaults keep sudo_tools empty, so nothing tries
# to escalate in-image.
RUN useradd --uid 10001 --create-home --home-dir /var/lib/raven-nest raven

COPY --from=gobuild /go/bin/katana /go/bin/dalfox /usr/local/bin/
COPY --from=build /src/target/release/raven-server /usr/local/bin/raven-server

# The image's own config, in the system-wide place the server looks. It turns
# off sudo and tells the server that nmap and masscan already have raw-socket
# access through the file capabilities set above. Mount your own file over it
# to change settings.
COPY config/container.toml /etc/raven-nest/config.toml

# Ship the docs + default config inside the image so they travel with the package
# and are readable without the repo, e.g.:
#   docker run --rm --entrypoint cat ghcr.io/tidynest/raven-nest-mcp:latest \
#     /usr/share/doc/raven-nest-mcp/docs/USAGE.md
# The guides keep their docs/ subfolder so the relative links in the README and
# between the guides still resolve. Every docs/*.md is shipped, so a new guide
# needs no change here.
COPY README.md LICENSE CHANGELOG.md SECURITY.md CONTRIBUTING.md \
    config/default.toml \
    /usr/share/doc/raven-nest-mcp/
COPY docs/*.md /usr/share/doc/raven-nest-mcp/docs/

# Static OCI labels so any build (incl. local `docker build`) is well-described on
# the package page. CI additionally injects version/revision/created via
# docker/metadata-action (see release.yml). The mcp-name label is required by the
# MCP registry's oci ownership check - keep it == server.json `name`.
LABEL org.opencontainers.image.source="https://github.com/tidynest/raven-nest-mcp" \
    org.opencontainers.image.title="Raven Nest MCP" \
    org.opencontainers.image.description="AI-driven penetration testing - 22 bundled security tools behind 46 safety-hardened MCP endpoints (Metasploit tools require a separate msfrpcd)." \
    org.opencontainers.image.documentation="https://github.com/tidynest/raven-nest-mcp/blob/main/docs/USAGE.md" \
    org.opencontainers.image.licenses="Apache-2.0" \
    io.modelcontextprotocol.server.name="io.github.tidynest/raven-nest-mcp"

# Run as the dedicated non-root user. nmap and masscan get raw sockets through
# the file capabilities set above. Override with `-u 0` only if a workflow
# truly needs root.
USER raven

ENTRYPOINT ["raven-server"]
