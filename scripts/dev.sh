#!/usr/bin/env bash
# Runs the project's checks inside the official Rust image, so they behave the same on Linux,
# macOS and Windows (Git Bash / WSL) and match CI. Needs only Docker.
#
#   scripts/dev.sh fmt        cargo fmt --check
#   scripts/dev.sh fmt-fix    cargo fmt (rewrites your working tree)
#   scripts/dev.sh lint       cargo clippy --all-targets --all-features -- -D warnings
#   scripts/dev.sh test       cargo test (no database needed)
#   scripts/dev.sh db-test    cargo test --features db-tests against a throw-away PostgreSQL
#   scripts/dev.sh check      fmt + lint + test + db-test (what CI runs)
#
# The source is copied into the container, so `target/` and build output never touch your
# working tree; compiled artefacts live in the `pg-target` Docker volume and are reused (the
# dependencies; the crate itself is rebuilt on every run).
set -euo pipefail

cd "$(dirname "$0")/.."
IMAGE="${RUST_IMAGE:-rust:1-bookworm}"
JOBS="${CARGO_BUILD_JOBS:-2}"

# Git Bash on Windows rewrites paths like /src and needs a Windows-style host path for Docker.
export MSYS_NO_PATHCONV=1
HOST_DIR="$(pwd -W 2>/dev/null || pwd)"

# docker_run <extra docker args...> -- <shell script>
docker_run() {
  local args=()
  while [ "$1" != "--" ]; do args+=("$1"); shift; done
  shift
  docker run --rm "${args[@]}" \
    -v pg-cargo-registry:/usr/local/cargo/registry \
    -v pg-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e CARGO_BUILD_JOBS="$JOBS" \
    -e CARGO_PROFILE_DEV_DEBUG=0 \
    "$IMAGE" sh -c "$1"
}

# Copy the tree (without target/ and .git/) to a scratch directory inside the container.
# `-m` stamps the copied files with the current time. Without it they keep the host's modification
# times, and cargo (which compares mtimes) can take a *stale build* in the shared target volume for
# up to date: e.g. after a mutated copy of a file was built there, the original, older-looking
# file would reuse the mutant's binary.
COPY='mkdir /work && tar -C /src --exclude=./target --exclude=./.git -cf - . | tar -C /work -xmf - && cd /work'
COMPONENTS='rustup component add clippy rustfmt >/dev/null 2>&1'

fmt()  { docker_run -v "$HOST_DIR:/src:ro" -- "$COPY && $COMPONENTS && cargo fmt --check && echo 'fmt: ok'"; }
lint() { docker_run -v "$HOST_DIR:/src:ro" -- "$COPY && $COMPONENTS && cargo clippy --all-targets --all-features -- -D warnings && echo 'lint: ok'"; }
test_() { docker_run -v "$HOST_DIR:/src:ro" -- "$COPY && cargo test"; }

fmt_fix() {
  # Mounted read-write on purpose: this is the one command that edits your files.
  docker_run -v "$HOST_DIR:/work" -- "cd /work && $COMPONENTS && cargo fmt && echo 'fmt-fix: done'"
}

db_test() {
  local net="persona-guard-test-$$" pg="persona-guard-pg-$$"
  docker network create "$net" >/dev/null
  # shellcheck disable=SC2064
  trap "docker rm -f $pg >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true" EXIT
  docker run -d --name "$pg" --network "$net" -e POSTGRES_PASSWORD=pw postgres:16-alpine >/dev/null
  for _ in $(seq 1 40); do
    docker exec "$pg" pg_isready -U postgres >/dev/null 2>&1 && break
    sleep 1
  done
  docker_run --network "$net" -v "$HOST_DIR:/src:ro" \
    -e "DATABASE_URL=postgres://postgres:pw@$pg:5432/postgres" \
    -- "$COPY && cargo test --features db-tests"
}

case "${1:-}" in
  fmt) fmt ;;
  fmt-fix) fmt_fix ;;
  lint) lint ;;
  test) test_ ;;
  db-test) db_test ;;
  check) fmt && lint && test_ && db_test ;;
  *)
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
