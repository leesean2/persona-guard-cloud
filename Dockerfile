# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /app

# Cache dependencies: build a stub first so source edits don't invalidate the crate download/compile.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release \
    && rm -rf src target/release/deps/persona_guard* target/release/persona-guard* \
              target/release/.fingerprint/persona-guard-*

COPY migrations ./migrations
COPY src ./src
# The analyst screen is embedded into the binary (include_str!).
COPY static ./static
# Copied files can be older than the stub build output; force cargo to rebuild the real crate.
RUN touch src/main.rs src/lib.rs && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --uid 10001 app
COPY --from=build /app/target/release/persona-guard /usr/local/bin/persona-guard
USER app
ENV BIND_ADDR=0.0.0.0:8080 RUST_LOG=info
EXPOSE 8080
# /ready checks the database; /health only says the process is up (use it for a liveness probe).
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
    CMD curl -fsS http://127.0.0.1:8080/ready || exit 1
CMD ["persona-guard"]
