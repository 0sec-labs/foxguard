# AGENTS.md — foxguard

This repository is the home of foxguard, the Rust static analysis scanner. Code, rules, tests, docs, issues, pull requests and releases all live here. [0security](https://github.com/0sec-labs/0security) does not compile foxguard: it pins a `foxguard-vX.Y.Z` release from this repository (`deploy/foxguard.pin` there) and verifies its checksums and attestations, which are tied to `.github/workflows/foxguard-release.yml` here. Keep that workflow's file name.

## Layout

- The crate is at the repository root: `Cargo.toml`, `Cargo.lock`, `build.rs`, `rust-toolchain.toml` (pinned compiler), `deny.toml`, `src/`, `rules/`, `tests/`, `vendor/`, `benchmarks/`, `schemas/`, `docs/`.
- `src/github_app/` and `src/bin/foxguard_github_app.rs` are the hosted GitHub App, behind the `github-app` feature.
- `action/` (GitHub Action), `packages/npm/`, `pyproject.toml` (PyPI wheels), `vscode-extension/`, `plugins/`, `www/` (foxguard.dev), `Dockerfile.github-app*`.

## Commands

- `bash scripts/ensure-rust.sh` installs the pinned toolchain.
- `cargo build --locked`, `cargo test --locked` (a targeted `--test <name>` subset is fine locally; CI runs the full suite), `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo fmt --all --check`.

## Releases

- `foxguard-vX.Y.Z`: binaries for 0security, published by the manual `foxguard-release.yml` workflow (dry run by default). Bump `Cargo.toml`/`Cargo.lock` first.
- `vX.Y.Z`: the npm, PyPI, crates.io, VS Code and GitHub App image release (`workflow.yml`, `scripts/release.sh`, `docs/releasing.md`).
- Never create tags or run a publishing release without an explicit request.

## Brand note

Do not use the pwnkit / 0cloud fang mark as a 0sec logo.

The fang / cloud-fang icon belongs to pwnkit and 0cloud product
surfaces. The 0sec parent-company mark is the aperture wordmark: a
chamfered-octagon `0` cut by a crimson slash, followed by blocky `SEC`
letterforms. Do not render plain unaccented `0sec` as a visual wordmark.

The canonical implementation is documented in the local 0sec site at:

- `0sec-www/src/components/oss/OsecAperture.astro`
- `0sec-www/public/brands/0sec/0sec-aperture-white.svg`
- `0sec-www/public/brands/0sec/0sec-aperture-ink.svg`

When adding "by 0sec" provenance to foxguard surfaces, link it to
`https://0.security` and use the actual 0sec wordmark treatment. Do not
copy product icons from pwnkit, 0cloud, foxguard, or OpenSOAR and
present them as the 0sec logo.
