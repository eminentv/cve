FROM rust:1.85-bookworm AS builder

WORKDIR /build

# Layer 1: cache dependencies (only rebuilds when Cargo.toml/lock change)
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs
RUN cargo build --release
RUN rm -rf src && find target/release/deps -name 'cve_collector*' -delete

# Layer 2: build actual source (uses cached deps from above)
COPY src/ src/
COPY tests/ tests/
RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -r -s /usr/sbin/nologin cve-collector

WORKDIR /app

COPY --from=builder /build/target/release/cve-collector /app/cve-collector
COPY config/ /app/config/
COPY mappings/ /app/mappings/

RUN mkdir -p /app/state /app/out && chown -R cve-collector:cve-collector /app

USER cve-collector

ENTRYPOINT ["/app/cve-collector"]
CMD ["--config", "/app/config/config.yaml"]
