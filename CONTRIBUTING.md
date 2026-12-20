# Contributing to foxguard

This repository is the home of foxguard: code, rules, tests, issues, pull requests and releases are handled here. [0security](https://github.com/0sec-labs/0security) consumes pinned `foxguard-vX.Y.Z` releases from this repository and does not build the scanner itself, so scanner changes land here first and reach 0security when its pin is bumped.

> Status: 2026-12-20. Living document.

## Adding a rule

Each language has its own rule file in `src/rules/`. To add a new rule:

1. Add a struct in the appropriate language file (e.g., `src/rules/javascript.rs`)
2. Use the `impl_rule!` macro to define rule metadata and the check body — see any existing rule for the pattern
3. Register it in `src/rules/mod.rs` inside `RuleRegistry::new()`
4. Add a test case to the corresponding fixture in `tests/fixtures/`
5. Run `cargo test` and `cargo clippy -- -D warnings`

The `impl_rule!` macro (defined in `src/rules/mod.rs`) eliminates boilerplate — each rule is a one-liner for metadata plus the check logic. Look at any existing rule in `src/rules/go.rs` for the pattern.

The Rust registry is the single source of truth for rule metadata. The `rust` CI job (`cargo test`) exercises native registration and filtering; rule behavior is covered by the Rust and fixture suites. There is no website catalog to regenerate.

### Rust vs YAML rule packs

Use a YAML rule pack under `rules/<area>/<class>/` if the detection is Semgrep-shaped — `pattern-regex` / `pattern-not-regex` with `paths.include` / `paths.exclude`, scoped to a specific bug class or vendor corpus. Drop the YAML in place and rebuild; `include_dir!` snapshots `rules/` at compile time and `RuleRegistry::new()` registers it alongside the Rust core. See [`rules/README.md`](./rules/README.md) for the layout and calibration-test convention.

YAML rule IDs must use a pack-specific namespace, for example `kernel/dirty-frag/<rule-name>` or `acme/security/<rule-name>`. Do not use reserved built-in namespaces: `py/`, `js/`, `go/`, `java/`, `php/`, `ruby/`, `cs/`, `csharp/`, `swift/`, `kotlin/`, `rs/`, `rust/`, `config/`, or `manifest/`.

Add a Rust rule (per the steps above) when the detection needs cross-file taint, custom Rust types or traits, or non-trivial AST analysis that the Semgrep-compat surface can't express.

## Adding a language

1. Add the tree-sitter grammar to `Cargo.toml`, or bundle patched sources under `vendor/` and register them in `build.rs`
2. Add a `Language` variant in `src/lib.rs`
3. Update `src/engine/parser.rs` and `src/engine/scanner.rs`
4. Update `src/rules/semgrep_compat.rs` language mapping
5. Create `src/rules/<language>.rs` with rules
6. Register in `src/rules/mod.rs`
7. Add a test fixture in `tests/fixtures/`

## Development

The compiler is pinned in `rust-toolchain.toml`; `scripts/ensure-rust.sh` installs it.

```sh
cargo build --locked                                          # build
cargo test --locked                                           # run tests (a targeted --test <name> subset is fine locally)
cargo clippy --locked --all-targets --all-features -- -D warnings   # lint, including the github-app feature
cargo fmt --all                                               # format
```

CI (`.github/workflows/ci.yml`) runs the full suite, the Semgrep parity suites, the
benchmark metadata checks, the OWASP Benchmark precision guard and a glibc 2.28
baseline build on Linux; `foxguard-macos.yml` runs Clippy and tests on macOS as an
advisory check.

### Tooling safety regressions

```sh
python3 -m unittest benchmarks.test_compare_versions
node --test scripts/linux-codeql-dirty-frag.test.mjs
```

The benchmark tests use real local Git worktrees and Cargo builds to check
ownership and cleanup. The CodeQL tests exercise Bash counting, failure
propagation, and scratch cleanup with fixture commands; they do not run a
CodeQL database build.

### Updating bundled grammars

`build.rs` compiles the bundled parsers with namespaced entrypoints. Normal Cargo
builds use the committed C sources and do not require Node or the grammar generator.
Each vendor directory retains its upstream MIT license.

| Grammar | Upstream source |
| --- | --- |
| Bash | [tree-sitter-bash v0.23.3](https://github.com/tree-sitter/tree-sitter-bash/tree/v0.23.3) |
| C | [tree-sitter-c v0.24.2](https://github.com/tree-sitter/tree-sitter-c/tree/v0.24.2) |
| JavaScript | [tree-sitter-javascript v0.23.1](https://github.com/tree-sitter/tree-sitter-javascript/tree/v0.23.1) |
| TypeScript and TSX | [tree-sitter-typescript v0.23.2](https://github.com/tree-sitter/tree-sitter-typescript/tree/v0.23.2) |

Edit the grammar or external scanner, then regenerate with Node and npm:

```sh
node vendor/generate.mjs
cargo test --locked --test parser_coverage
cargo test --locked
```

The script pins tree-sitter CLI 0.25.10 and ABI 14. It also corrects the generated
ECMAScript lexers' implicit EOF guards to use `lexer->eof` rather than treating
every NUL as EOF. External template scanners use the same distinction. Scanned
source bytes and finding positions remain unchanged.

The TypeScript patch retains import-type call alternatives until the surrounding
syntax resolves them. The C patch pairs separately guarded linkage braces and
allows GNU register bindings with initializers. Bash retains its POSIX `<>`
read-write redirection patch and uses a separate concatenation token inside
parameter expansions so URL punctuation does not become shell syntax.

Keep `parser_coverage` passing when updating these sources: valid constructs must
retain security findings at their original positions, and malformed source must
still produce parse errors. Commit regenerated parser files with the source edits.

## Project structure

```
src/              # Rust source
  rules/          # One file per language (javascript.rs, python.rs, etc.)
  engine/         # Scanner, parser
  report/         # Terminal, JSON, SARIF output
  secrets.rs      # Secrets scanning
www/              # foxguard.dev (Astro)
  src/data/       # Website feature and comparison content
  src/content/    # Blog posts (markdown)
vscode-extension/ # VS Code extension
packages/npm/     # npm wrapper (downloads binary)
action/           # GitHub Action
benchmarks/       # Benchmark suite
```

## Releasing

There are two release lines:

- **`foxguard-vX.Y.Z`: the binaries 0security pins.** Bump `version` in `Cargo.toml`
  and `Cargo.lock` on `main`, then run the `Foxguard: Release` workflow
  (`.github/workflows/foxguard-release.yml`) by hand with tag `foxguard-v<version>`.
  It is a dry run by default; turn `dry_run` off to publish four platform binaries,
  `checksums.txt`, a keyless signature and build-provenance attestations. 0security
  then copies `checksums.txt` into its `deploy/foxguard.pin`. These tags never match
  `v*`, so they do not trigger the package release below.
- **`vX.Y.Z`: the standalone packages** (npm, PyPI, crates.io, VS Code, GitHub App image).

Prepare `vX.Y.Z` releases on a dedicated branch after writing the versioned release notes:

```sh
./scripts/release.sh 0.14.0
```

This prepares a tag-driven release:

- bumps Cargo, npm, and VS Code extension versions
- refreshes the tracked VS Code lockfile
- runs the verification suite
- prints commit, pull-request, and tagging instructions without publishing

The GitHub `Release` workflow then:

- verifies the tag matches all package versions
- builds the release binaries
- creates the GitHub Release
- publishes crates.io, npm, native CLI wheels on PyPI, the VS Code extension, and the GitHub App image

For the full runbook and recovery rules, see the [release runbook](./docs/releasing.md).

Required GitHub repository secrets:

- `CARGO_REGISTRY_TOKEN`
- `NPM_TOKEN`
- `VSCE_PAT`

## Pull requests

- One feature or fix per PR
- Include tests for new rules
- Run `cargo fmt` and `cargo clippy` before submitting
