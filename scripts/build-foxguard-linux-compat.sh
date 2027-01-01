#!/usr/bin/env bash
# Build the Linux Foxguard against an old glibc so one binary runs on Amazon
# Linux 2023 (glibc 2.34), Ubuntu 22.04, Debian 12 and everything newer.
#
# A binary needs the glibc of the machine that linked it. GitHub's ubuntu-latest
# is Ubuntu 24.04 (glibc 2.39), so a plain `cargo build` there cannot start on
# older distributions (0sec-labs/0security#1011). This builds inside manylinux_2_28 (AlmaLinux 8,
# glibc 2.28, native gcc) instead, with the toolchain pinned in
# rust-toolchain.toml, and then enforces the baseline with
# scripts/check-glibc-baseline.sh.
#
# Why a container and not cargo-zigbuild or musl: the tree contains C grammars
# (build.rs, vendored and crate-provided tree-sitter parsers) and aws-lc-sys, so
# the compiler matters. A native gcc in a pinned image is what those crates are
# tested with; zig cc swaps compiler, libc headers and libc++ at once, and musl
# changes the allocator and DNS resolver behaviour of a network-capable binary.
#
# Usage: scripts/build-foxguard-linux-compat.sh <output-file>
# Needs docker; builds for the host architecture (x86_64 or aarch64).
set -euo pipefail

out="${1:?usage: build-foxguard-linux-compat.sh <output-file>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Pinned by digest (manylinux_2_28 images, glibc 2.28). Bump deliberately.
case "$(uname -m)" in
  x86_64|amd64) image="quay.io/pypa/manylinux_2_28_x86_64@sha256:d325f4e0a9735c2dd2f37e20ebd5e3c062ad21de0f33cdb8b932d094662f0c05" ;;
  aarch64|arm64) image="quay.io/pypa/manylinux_2_28_aarch64@sha256:30c76996869faa6f490fd7f77ba3f67a87618addce04f32e7c5ce0e012777b46" ;;
  *) echo "build-foxguard-linux-compat: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

# Separate target dir so a host build (other glibc) is never mixed with this one.
target_dir="${COMPAT_TARGET_DIR:-$root/target/foxguard-compat}"
cache_dir="${COMPAT_CACHE_DIR:-$root/target/foxguard-compat-home}"
mkdir -p "$target_dir" "$cache_dir"

docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/work-home -e CARGO_HOME=/work-home/.cargo -e RUSTUP_HOME=/work-home/.rustup \
  -e CARGO_TARGET_DIR=/work-target -e CARGO_TERM_COLOR=never \
  -v "$root:/src:ro" -v "$target_dir:/work-target" -v "$cache_dir:/work-home" \
  -w /src "$image" \
  bash -euo pipefail -c '
    # /src is read-only; ensure-rust only reads rust-toolchain.toml from it.
    bash scripts/ensure-rust.sh
    export PATH="$CARGO_HOME/bin:$PATH"
    cargo build --release --locked --bin foxguard
  '

mkdir -p "$(dirname "$out")"
cp -f "$target_dir/release/foxguard" "$out"
chmod 755 "$out"
bash "$root/scripts/check-glibc-baseline.sh" "$out"
