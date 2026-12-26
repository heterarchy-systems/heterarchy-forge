# syntax=docker/dockerfile:1
# Multi-stage build for the standalone Forge HTTP backend binary.
#
# The build stage compiles the backend on Linux with the pinned toolchain and
# runs the real_execution suite there over a real loopback listener.
#
# The host `.cargo/config.toml` points at a macOS-specific SSD target dir, so
# it is deliberately not copied; the container keeps its own target dir.

FROM rust:1.98.0-slim AS build
WORKDIR /build
ENV CARGO_TARGET_DIR=/build/target
ENV TMPDIR=/build/tmp
RUN mkdir -p "$TMPDIR"
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY vendor ./vendor
COPY xtask ./xtask
COPY crates ./crates
# Workspace registration writes and checks real Git excludes.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git procps \
    && rm -rf /var/lib/apt/lists/*
# The vendored policy crate resolves through [patch.crates-io] and must stay
# in the build context; `--locked` proves the build reproduces Cargo.lock.
RUN cargo build --locked --release -p forge-backend
RUN cargo test --locked -p forge-backend --test real_execution

# Same Debian release as the build stage: the dynamic binary must find a
# compatible glibc (rust:1.98-slim is Debian 13 trixie).
FROM debian:trixie-slim AS runtime
ARG OCI_VERSION=dev
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system forge \
    && useradd --system --gid forge --home-dir /state --shell /usr/sbin/nologin forge \
    && mkdir -p /state \
    && chown forge:forge /state
COPY --from=build /build/target/release/forge-backend /usr/local/bin/forge-backend
LABEL org.opencontainers.image.source="https://github.com/heterarchy-systems/heterarchy-forge" \
      org.opencontainers.image.version="${OCI_VERSION}"
USER forge
WORKDIR /state
# No environment-variable compatibility layer: the existing strict JSON
# config contract is the only configuration surface.
# Shell form is required here: exec-form cannot carry the `||` fallback.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/forge-backend"]
CMD ["serve", "/config/forge-backend.json"]
