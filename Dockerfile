# Update both architecture index digests in a reviewed PR after running the gates.
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY vendor vendor
COPY src src
COPY static static

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN cargo build --locked --release

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates publicsuffix libsqlite3-0 curl \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 -m 0700 /app/data

WORKDIR /app
COPY --from=builder /app/target/release/simply_dns_list /usr/local/bin/simply_dns_list
COPY static /app/static
USER 10001:10001
EXPOSE 3005

ENV DATABASE_URL=sqlite://data/simply_dns_list.db?mode=rwc \
    RUST_LOG=info \
    BIND_HOST=0.0.0.0 \
    DNS_LIST_REQUIRE_ENCRYPTION=true \
    PORT=3005

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:3005${HTTP_MOUNT_PATH%/}/ready" || exit 1

CMD ["simply_dns_list"]
