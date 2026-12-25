FROM rust:slim AS builder

WORKDIR /app
COPY Cargo.toml ./
COPY vendor vendor
COPY src src
COPY static static

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN cargo build --release

FROM ghcr.io/studyfranco/docker-baseimages-debian:testing-minimal

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates publicsuffix libsqlite3-0 curl \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 /app/data

WORKDIR /app
COPY --from=builder /app/target/release/simply_dns_list /usr/local/bin/simply_dns_list
COPY static /app/static
EXPOSE 3005

ENV DATABASE_URL=sqlite://data/simply_dns_list.db?mode=rwc \
    RUST_LOG=info \
    BIND_HOST=0.0.0.0 \
    DNS_LIST_REQUIRE_ENCRYPTION=true \
    PORT=3005

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:3005${HTTP_MOUNT_PATH%/}/ready" || exit 1

CMD ["simply_dns_list"]
