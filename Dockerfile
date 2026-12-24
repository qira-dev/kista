# syntax=docker/dockerfile:1

FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build -p kista-cli --release --locked \
      --features backend-webdav,serve-append && \
    strip target/release/kista

FROM alpine:3.21 AS runtime
RUN apk add --no-cache ca-certificates openssh-client

ARG VERSION=3.3.0
LABEL org.opencontainers.image.title="kista" \
      org.opencontainers.image.description="Content-addressed, end-to-end encrypted backup CLI for Linux written in Rust" \
      org.opencontainers.image.source="https://github.com/qira-dev/kista" \
      org.opencontainers.image.url="https://github.com/qira-dev/kista" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=builder /src/target/release/kista /usr/local/bin/kista
ENTRYPOINT ["/usr/local/bin/kista"]
CMD ["--help"]
