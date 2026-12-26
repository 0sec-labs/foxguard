<p align="center">
  <a href="https://0.security">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="www/public/foxguard-lockup-dark.png" />
      <img src="www/public/foxguard-lockup-light.png" width="460" alt="foxguard by 0security" />
    </picture>
  </a>
</p>

<h1 align="center">foxguard</h1>

<p align="center">
  <strong>Fast local security scanning for code, secrets, dependencies, and crypto risk.</strong>
  <br />
  <sub>The static analysis engine of <a href="https://github.com/0sec-labs/0security">0security</a>, the security agent for your code.</sub>
</p>

<p align="center">
  <a href="https://github.com/0sec-labs/foxguard/actions/workflows/ci.yml"><img src="https://github.com/0sec-labs/foxguard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://crates.io/crates/foxguard"><img src="https://img.shields.io/crates/v/foxguard?color=d97706&label=crates.io" alt="crates.io" /></a>
  <a href="https://www.npmjs.com/package/foxguard"><img src="https://img.shields.io/npm/v/foxguard?color=d97706&label=npm" alt="npm" /></a>
  <a href="https://pypi.org/project/foxguard/"><img src="https://img.shields.io/pypi/v/foxguard?color=d97706&label=PyPI" alt="PyPI" /></a>
  <a href="https://github.com/apps/foxguard-app/installations/new"><img src="https://img.shields.io/badge/GitHub_App-Install-2ea44f?logo=github" alt="Install GitHub App" /></a>
</p>

```sh
npx foxguard .
```

<p align="center">
  <img src="assets/demo.gif" alt="foxguard scan demo" width="640" />
</p>

## Why

- <img height="14" src="https://raw.githubusercontent.com/0sec-labs/.github/main/profile/assets/icons/checklist.png" alt="">&nbsp; 200+ built-in rules across 13 source languages, plus FreeMarker and JSP template, config and manifest checks
- <img height="14" src="https://raw.githubusercontent.com/0sec-labs/.github/main/profile/assets/icons/git-branch.png" alt="">&nbsp; Taint tracking for 14 languages, with cross-file analysis for Python, JavaScript, Go, Java, Ruby, PHP, C#, and Kotlin
- <img height="14" src="https://raw.githubusercontent.com/0sec-labs/.github/main/profile/assets/icons/zap.png" alt="">&nbsp; Fast local and CI scans, with diff mode for “what did this branch add?”
- <img height="14" src="https://raw.githubusercontent.com/0sec-labs/.github/main/profile/assets/icons/key.png" alt="">&nbsp; Secrets scanning, OSV-backed dependency scanning, and post-quantum crypto audit
- <img height="14" src="https://raw.githubusercontent.com/0sec-labs/.github/main/profile/assets/icons/plug.png" alt="">&nbsp; Semgrep/OpenGrep-compatible YAML bridge that loads ~98% of the public registry ([coverage report](docs/parity/registry-coverage.md))
- <img height="14" src="https://raw.githubusercontent.com/0sec-labs/.github/main/profile/assets/icons/file-code.png" alt="">&nbsp; Terminal, JSON, SARIF, CycloneDX 1.6 CBOM, and Semgrep-compatible JSON output

## Install

```sh
npx foxguard .                                      # zero install
pipx install foxguard                               # prebuilt CLI from PyPI
curl -fsSL https://foxguard.dev/install.sh | sh     # prebuilt binary (macOS/Linux)
cargo install --git https://github.com/0sec-labs/foxguard foxguard --locked   # current main from source
curl -fsSL https://raw.githubusercontent.com/0sec-labs/0security/main/install.sh | bash   # with 0security
```

This repository is the home of foxguard: development, issues and releases happen here. [0security](https://github.com/0sec-labs/0security) does not build foxguard itself; it ships a pinned `foxguard-vX.Y.Z` release from this repository (see [releasing](docs/releasing.md)) and its installer puts `foxguard` next to `0`, verified against the release `checksums.txt`. The npm, PyPI, crates.io and install-script channels follow the `vX.Y.Z` releases and can lag the pinned releases.

Standalone binary installers verify GitHub release binaries against `checksums.txt`. Release binaries also publish GitHub artifact attestations; use `gh attestation verify` for manual verification, or see [release provenance](docs/release-provenance.md).

PyPI wheels support Python 3.9+ on Linux glibc 2.28+ (x86_64/ARM64), macOS
(Intel/Apple Silicon), and Windows x86_64. In an existing Python virtual
environment, use `python -m pip install foxguard` instead. These install the native
CLI without a Rust compiler or a runtime binary download; no Python API is
provided. Alpine/musl users should use the standalone Linux release binaries.

**GitHub Action:**

```yaml
- uses: 0sec-labs/foxguard/action@v0.14.2
  with:
    path: .
    severity: medium
    fail-on-findings: "true"
    upload-sarif: "true"
```

**pre-commit:**

```yaml
repos:
  - repo: https://github.com/0sec-labs/foxguard
    rev: v0.14.2
    hooks:
      - id: foxguard
```

Integrations: [GitHub App](https://github.com/apps/foxguard-app/installations/new), [VS Code](https://marketplace.visualstudio.com/items?itemName=peaktwilight.foxguard), [Claude Code plugin](docs/claude-code-integration.md), [MCP server](docs/mcp-server.md) (`foxguard-mcp`), and a language server (`foxguard lsp`, [docs](docs/agent-editor-integration.md#language-server)) for editor diagnostics, hover explanations and suppression quick fixes.

### Hosted GitHub App operations

`foxguard-github-app` writes newline-delimited JSON logs. Completed and failed
scans use `event=foxguard.scan.completed` and `event=foxguard.scan.failed`, with
delivery, installation, repository, PR, commit, duration, and `usage_scope`
fields for correlation. Keep identifiers as log fields, not metric labels.

Set `FOXGUARD_INTERNAL_ACCOUNTS` to a comma-separated list of your own GitHub
accounts and organizations. Matching is case-insensitive. Other owners are
classified as `external`; an unset list or missing owner produces `unknown`.
External activity is not proof of a paying customer, and scans are not people.

The installation registry is reconciled against all pages of GitHub's App
installation API at startup and hourly. Failed refreshes retain existing state;
concurrent webhooks take precedence. Sparse webhook metadata preserves known
account details and observed repository names. Those names are not a complete
inventory of an installation's accessible repositories.

Persist `FOXGUARD_INSTALLATIONS_PATH` and `FOXGUARD_PULL_REQUEST_JOBS_PATH` on
durable storage. Monitor `foxguard.installations.reconcile_failed` alongside
scan failures; `foxguard.installations.reconciled` reports the total and
internal/external/unknown installation counts after a successful refresh.
Size `FOXGUARD_PR_WORKERS` against measured scanner peak memory and the
container memory limit: child-process OOM kills can occur without restarting
the hosted application.

## Quick Start

```sh
foxguard .                              # scan everything
foxguard diff main .                    # only new findings vs main
foxguard diff main . --staged           # pre-commit: new findings in staged files only
git diff --name-only -z main | foxguard diff main . --changed-files-from -   # only those files
foxguard tui .                          # interactive terminal review
foxguard secrets .                      # leaked credentials and keys
foxguard sca .                          # dependency vulnerabilities from OSV
foxguard pqc .                          # post-quantum crypto audit
foxguard --format sarif . > results.sarif
foxguard --format semgrep-json .        # Semgrep CLI-compatible JSON
```

Use `foxguard --fix src/` or `foxguard --fix src/app.py` to apply supported taint
fixes in place. Targets are checked against the canonical scan directory or the
selected file; findings outside that scope are skipped. Python command-injection
fixes add `import subprocess` when needed, preserving module docstrings and future
imports. Review generated changes before committing.

File read, metadata, and directory-traversal failures in the native code scanner
exit `2` instead of producing a successful report or overwriting a baseline.
Intentional exclusions and unsupported, binary, or oversized files remain skips;
inspect the skipped-file notices when checking scan coverage.

## Foxguard Intermediate Representation (FIR)

`foxguard fir example.c` prints a typed control-flow graph as JSON.
Use `foxguard fir -` for standard input. The command reads one UTF-8 C
translation unit (up to 1 MiB), without compiling or executing it. The Rust
API is `foxguard::fir::lower_c(source)`. Ordinary scans do not run FIR.

```sh
printf 'int read_or(int *p, int fallback) { if (p) return *p; return fallback; }\n' | foxguard fir -
```

FIR schema version 3 uses zero-based indices into `functions`, `locals` and
`blocks`. Block zero is entry. Parameters occupy the first `parameterCount`
locals and are live on entry. `live` and `dead` delimit automatic storage,
not ownership or initialization. A value ID is the index of an earlier
`eval` instruction in the **same block**. `store` writes to a local or
through a pointer. Each block ends in a jump, scalar branch or return.
Spans use half-open UTF-8 byte offsets and one-based lines and byte columns.

The input language is deliberately small: function definitions, signed
32-bit `int`, `int *`, `void` returns, single local declarations, decimal
integers, arithmetic and comparisons, address-of and dereference, assignment,
standalone `++`/`--`, `if`/`else`, short-circuit conditions, `while`, `break`,
`continue` and `return`. Direct calls to the current or an earlier definition
can stand alone or supply a local, initializer or return value. Nested side
effects, globals, general preprocessing, qualifiers, structs and casts are
not modeled. Syntax, binding, type or unsupported-input errors exit 2 with a
diagnostic on stderr instead of exporting a partial module.

### Ownership and borrowing

Run `foxguard fir --check example.c` or call
`foxguard::fir::check_ownership(&module)` on the result of `lower_c`.
Plain `fir` still exports the graph without checking it.

```sh
printf 'int f(void) { int x = 1; int *p = &x; x = 2; return *p; }\n' | foxguard fir --check -
```

Here `x = 2` conflicts with the live borrow through `p`. Moving the write
before `&x` or writing through `*p` avoids that conflict. Each automatic
object owns its storage. Copying an `int *` creates an alias, not a move.
Read-only uses can share storage; a pending write needs exclusive access.
Loans end at last use or reassignment, including across branches and loops.
Direct calls propagate pointer reads, writes and returned aliases.

The JSON report includes `functionsChecked` and `diagnostics` with a code,
function, message, primary span and optional related location. Codes include
`uninitializedRead`, `expiredBorrow`, `escapingBorrow`, `borrowConflict` and
`nullDereference`. Exit status is 0 for no diagnostics, 1 for findings, or
2 for input, lowering or analysis errors, including exhausted analysis budgets.

This is a stricter policy than C, **not a safety proof**. Incoming pointer
parameters represent separate caller slots; known calls check for overlapping
arguments. Unknown callers are not checked. The analysis follows explicit
nulls and simple null guards, not arbitrary path correlations. Joins can
overestimate aliasing. Integer overflow is not checked.

### Heap ownership

```sh
printf 'int *make(void) { return calloc(1, sizeof(int)); }\nvoid run(void) { int *p = make(); free(p); }\n' | foxguard fir --check -
```

`malloc`, `calloc` and `realloc` accept computed byte sizes, including
`n * sizeof *p`. In schema 3, `bytes` is the **value ID** of the byte
count, not the count itself. FIR models four-byte `int` elements. The
allocation must hold at least one element and fit a 32-bit unsigned byte
count. `#include <stdlib.h>` is recognized without opening the header.

Use a temporary for `realloc`: on failure the old allocation still needs
cleanup; on success all old aliases are invalid, even if the address did
not change. Only the retained prefix keeps its initialization state.

```c
int *q = realloc(p, n * sizeof *p);
if (!q) { free(p); return 0; }
p = q;
```

A successful allocation must be freed or returned. Returning it transfers
that responsibility to the caller; copying its address does not create a
second allocation. `free` releases the object through any alias, including
in a helper. `free(NULL)` and `free(0)` have no effect. Check for allocation
failure before dereferencing. Unlike `calloc`, `malloc` leaves the `int`
uninitialized.

`--check` reports `heapLeak`, `invalidFree`, `doubleFree` and `useAfterFree`.
The checker distinguishes allocation and call sites, not an unbounded sequence
of objects at one site. A live allocation carried across a repeated allocation
at the same site can produce a possible leak. Recursive helpers are not
assumed to release their arguments on every path.

### Array and pointer bounds

One-dimensional `int` arrays support fixed lengths, initializer lists
(including inferred lengths and zero-filled tails), and decay to pointers.
`p[i]`, `&p[i]`, `p + i`, `i + p`, `p - i`, pointer differences, standalone
increments and `+=`/`-=` use element offsets. One-past pointers can be
formed, but not dereferenced or freed. Only the allocation base can be
passed to `free` or `realloc`.

`--check` reports `outOfBounds`, `invalidPointerDifference` and `invalidSize`.
Variable-length stack arrays, multidimensional arrays and casts remain
unsupported.

### Symbolic reasoning

`foxguard fir --check` uses integer ranges and comparisons on both branches
of a condition. For example, after `if (i < 0 || i >= n) return 0;`, the
checker knows `0 <= i < n`. It can discard contradictory branches before
checking lifetimes, initialization and bounds. Numeric assignments and
writes through aliases invalidate earlier facts about the modified local.

`outOfBounds` means the inferred index is outside a candidate object's
bounds. `possibleOutOfBounds` means a bounded range straddles the limit.
An unconstrained index alone does not trigger a finding. For example:

```c
void fill(void) {
    int a[4];
    int i = 0;
    while (i <= 4) { a[i] = i; i++; }
}
```

Here the body admits indices 0 through 4; use `i < 4`. The checker widens
growing ranges on loop back edges rather than unrolling each iteration.
For consecutive writes followed by a unit increment it can infer that
the elements before the counter are initialized. A skipped write or early
exit can prevent that conclusion.

This is bounded static analysis, not a proof. Joins can lose correlations,
and unknown arithmetic, non-unit strides and complex loops can lose precision.

### Memory-safety obligations

`foxguard fir --prove file.c` (or `foxguard fir --prove -` for stdin)
emits a versioned JSON report. The Rust API is
`foxguard::fir::proof_obligations(&module)`. Use `--prove` instead of
`--check` when unresolved conditions should fail a gate.

```sh
printf 'int f(int i) { int a[4] = {0}; if (i < 0 || i >= 4) return 0; return a[i]; }\n' | foxguard fir --prove -
```

For this access, forming the pointer requires `0 <= i <= 4`; reading it
requires `0 <= i < 4`. The guard narrows `i` to `[0, 3]`. Without the guard,
the bounds are `unknown` even if `--check` emits no finding.

Each `obligations` entry identifies a reachable function, block, instruction
(`null` at a terminator), source span, typed predicate, status and reason.
Numeric terms describe constants, affine inputs, intervals or unknown values.
Bounds include upper limits on both differences between index and length.
`counts` groups the results:

- `proven`: the inferred facts establish this condition.
- `violated`: the facts contradict it.
- `unknown`: the facts do not decide it, including missing caller contracts.

The report covers storage lifetime and initialization, nullability, bounds,
pointer differences, competing borrows, allocation sizes, release, escape
and cleanup. Object-specific goals apply to that candidate target. Cleanup
is required on each exit **if the allocation succeeded**. A callee is also
analyzed independently of its known callers.

Exit 0 means every emitted obligation was proven, 1 means at least one
violation or unknown, and 2 means an input or analysis error. Reports above
100,000 obligations are rejected rather than truncated. These results are
relative to the FIR model and inferred facts. They are not Lean certificates,
a verification of C-to-FIR translation, or a proof of safety for all C code.

### Check arithmetic, memory and callee summaries with Lean 4

With a trusted `lean` on `PATH` (tested with Lean 4.37.1 and its standard
library), add `--lean` to `--prove`. No Lake project or Mathlib is needed.
Use a default toolchain if running via elan; Foxguard runs Lean outside
the analyzed project.

```sh
printf 'int f(int i){int a[4]={0}; if(i<0 || i>=4)return 0; return a[i];}\n' |
  foxguard fir --prove --lean - > report.json
jq -er '.lean.certificate' report.json > Certificate.lean
lean -DwarningAsError=true Certificate.lean
```

`lean.verified` maps zero-based obligation indices to `goal_N` theorems.
A theorem checks the stated result, **including a violation**, not necessarily
safety. For example, Lean checks that every index and length satisfying the
reported ranges and difference constraints obey the strict read bound, or
that every such pair violates it. Pointer formation permits one past the end.
Lean also checks allocation byte limits. Each theorem requires a nonempty set
of inputs, so inconsistent ranges cannot establish a result by contradiction.

`lean.memory` lists obligation indices proved against concrete machine states.
These checks cover non-null pointers, live storage, initialized reads,
same-object pointer differences, competing borrows, valid `free`/`realloc`,
return lifetimes and cleanup. A program with only memory obligations can
produce a certificate. The arithmetic theorem indices remain in `lean.verified`.

- A stale pointer can fault when loaded from a local. Lean checks the raw
  cell before that fault, not just a later, potentially unreachable use.
- A borrow check compares concrete object IDs and element offsets for the
  named competitor and loan mode. It does not prove the Rust analysis found
  all future loans. Shared reads may coincide; exclusive accesses may not.
- Cleanup checks each successful allocation by identity, even after the last
  pointer is overwritten. Its storage must have been retired or returned
  by that frame. Failure creates no debt. A failed `realloc` leaves the
  old debt in place.

### Translation validation

`--prove --lean` embeds the FIR v3 graph, proposed block-entry facts,
function summaries and obligations in the replayable certificate. Lean starts with unrestricted
signed parameters and checks that every incoming edge is covered by the
destination's facts, including loop back edges. It reconstructs operands at
each use and checks the object, extent, offset, affine inputs and difference
bounds before accepting an arithmetic claim. Proving `0 < 4` is not enough
to justify `a[i]` unless the graph also justifies the claimed index.

The Rust API is `let input = foxguard::fir::lean_input(&module)?;` followed
by `foxguard::fir::verify_lean(&input)?`. Plain `--prove` does not collect
validation tables. Certificates include the input's function and local names.

Replay requires both the executable translation checks and a kernel-checked
proof for the decoded FIR and its verdicts. Each certificate specializes
`Kernel.validator_sound` as `verified_execution`. The theorem covers
every successful entry with empty initial memory and call stack, every
allocation schedule and every finite execution prefix. At a marked instruction
or exit with available operands, the arithmetic and memory checks must agree
with their verdicts. A violated verdict does not prove the site reachable;
a proven index does not guarantee a live pointer or initialized memory.

The proof checks loop entry and preservation, not a fixed iteration count.
Proof search can fail, for example on changing heap layouts across loop
iterations or recursive calls. Failure rejects the whole certificate. This
does not verify the C frontend, JSON decoder or completeness of the validator.
`lean.unknown` counts unresolved obligations. They are not certified, even
if every decided caller-side check succeeds.
Exit 0 requires the usual `--prove` gate and at least one Lean check;
no eligible goals yields exit 1 with a null certificate and version.
Missing Lean, a rejected certificate or a 30-second timeout yields exit 2
and no report. Plain `--prove` never runs Lean.

### Interprocedural summary soundness

`lean.summaries` lists the function IDs targeted by calls. `verified_summaries`
checks each reachable invocation in the supplied program, not all hypothetical
external callers. The proof executes the callee rather than assuming its
summary. It checks reads, writes and releases against the original arguments
of every enclosing call. A guaranteed write must actually occur, even if the
input was initialized. A consumed allocation must be retired on normal return.
Returned aliases must have the specified object and relative offset; fresh
results must match the declared size and initialization facts. A successful
resize retires the old object and preserves initialization in the shared
extent. Failure keeps the original object and its initialization guarantees.

Caller obligations use the actual argument expression and relative offset.
Two pointer arguments can produce separate bounds at one instruction. For
example, `read(a+1,2)` with `int read(int *p,int i){return p[i];}` checks index
3 in `a`, not 2. The callee's own bounds can still be unknown without a
caller contract. Proof search may reject recursive calls or loop layouts it
cannot generalize; an incomplete proof never yields a certificate.

### Executable FIR semantics in Lean

`src/fir/Semantics.lean` defines a small-step machine for typed FIR v3.
Each step executes one instruction or terminator. Frames share object storage
but have separate locals and block-local values. A new lifetime gets a fresh
object identity, even on a loop back edge. The machine checks signed 32-bit
arithmetic, truncates division toward zero and uses four-byte `int` cells.

To run the **last function** in the compact JSON from `foxguard fir` (with
`foxguard` and Lean 4 on `PATH`), start at the repository root:

```sh
(
  cd src/fir || exit 1
  export LEAN_PATH="$(mktemp -d)"
  for mod in Certificate Semantics Soundness Decode; do
    lean -o "$LEAN_PATH/$mod.olean" "$mod.lean" || exit 1
  done
  printf 'int f(int i){int a[2]={7,9};return a[i];}\n' |
    foxguard fir - | lean --run Run.lean 1000 1 1
)
```

This returns `return 9`. The optional arguments are a step limit (default
10,000), an allocation schedule (`1` succeeds, `0` fails, subsequent attempts
default to success), then integer or `null` arguments. A result is a return,
a fault, or `exhausted` for a still-running machine. One run is one path,
not a safety check. The model does not execute native C, enforce the stricter
borrow policy or treat an unreleased allocation as a runtime fault.

`Soundness.lean` relates finite runs to the step relation and proves
read-after-write and `realloc` properties. It connects the `--lean` predicates
to the machine's actual index, load and allocation checks **assuming the
concrete operands satisfy FIR's reported facts**.

`Arithmetic.lean` and `Symbolic.lean` prove interval transfer for successful
machine operations, both edges of integer comparisons, affine rewrites,
difference constraints, merges and widening. `InRange.sound` composes the
rules into a range guarantee; `derived_index` and `derived_allocation` use
such derivations to justify the machine checks. Trapping arithmetic is not
a successful result.

`Flow.lean` proves `analyze_sound` for every finite numeric trace from
signed inputs. It covers assignments, arbitrary clobbers, arithmetic,
edge filtering, joins and loop widening. A concrete execution cannot be
pruned, and its values satisfy the resulting ranges, differences and
exclusions. `trace_index` applies this to the machine's bounds check.
The proof is for the Lean transfers. It does not show that the Rust
worklist, alias analysis or C frontend always produce a matching trace.

Run the Lean-dependent tests, including graphs from the Rust frontend, with
`cargo test --locked --test fir_lean --test fir_semantics -- --include-ignored`.

## Terminal Review

Run `foxguard tui .` and choose **Scan**, **Diff**, **Secrets**, or **PQC** with
the arrows or Tab. In Diff mode, type the target branch before pressing Enter.
Wide terminals show findings beside their detail; smaller terminals use a list
with an expandable detail view. Source context, dataflow, and fixes remain
scrollable whenever the finding provides them.

The header separates scan statistics from baseline categories. Selected source
ranges are highlighted inline, without extra annotation rows. Opening controls
stay below the live detail pane while its content scrolls, and shortened file
locations retain their line and column suffixes. Search and dialogs own their
shortcuts while active.

If source context cannot be loaded, the saved finding snippet remains available.
Secrets use redacted snippets rather than loading raw source into the detail pane.

The loading card shows indeterminate activity and actual elapsed time, not a
percentage estimate. Ctrl+C exits during scanning.

| Key | Action |
|-----|--------|
| `j` / `k`, arrows, Home / End | Move between findings |
| `v` | Expand detail or return to the list/split view |
| PageUp / PageDown | Page the list, or scroll visible detail |
| `/`, Enter | Edit and apply a search |
| Ctrl+U | Clear the search being edited |
| Esc | Close a modal, cancel search edits, leave expanded detail, or clear applied filters |
| `0`–`4`, `c`, Shift+C | Minimum severity, confidence threshold, and sort order |
| `f` | Cycle All → Unreviewed → Todo → Reviewed → Ignore |
| `i` | Preview and apply triage actions |
| Space, `a`, `x` | Check one finding, toggle visible selections, and preview a batch action |
| Shift+F | Save, load, replace, or delete named filters; recover review storage |
| `b` | Cycle baseline categories when a comparison is available |
| Tab, Enter / `o` | Choose finding/source/sink and open it in your editor |
| `w`, `[` / `]` | Show notices and scroll their history; newest notices appear first |
| `e` | Export CBOM, JSON, or SARIF |
| `?`, `q` / Ctrl+C | Help and quit; Ctrl+C also works inside every modal |

Enter and `o` use a nonblank `$VISUAL`, then `$EDITOR`. Without either setting,
foxguard looks for `nvim`, `vim`, `nano`, or `vi` on `PATH` before considering an
available desktop opener. Headless terminals do not require `xdg-open`.
For example, run `VISUAL="nvim" foxguard tui .` or set
`EDITOR='code --wait'`. A broken explicit editor setting is reported rather than
silently replaced; if no editor is available, the TUI stays open with setup
guidance. Supported editors jump to the selected finding/source/sink line.

Review marks persist automatically in per-user storage, scoped to the canonical
project root and scan mode (including the target in Diff mode). Named filters
restore search, severity, confidence, review status, sorting, and baseline category
when loaded with Shift+F. They do not change repository scan configuration.
The list shows visible/total findings and review progress; changing filters or
sorting keeps the same finding selected when it remains visible. Canceling search
edits restores the previously applied query.

Checked findings survive filter changes. `x` opens batch actions; Enter shows the
exact targets, hidden-selection count, destination, and effect scope. Only `y`
applies the preview; Enter again does not confirm it, and Esc cancels without
writing. Baseline actions add exact fingerprints. Rule/file and project-wide
configuration actions can also affect unselected findings, as the preview warns.
If a configuration target fails, successful writes remain and outcomes are
reported; the batch is not a transaction.

Storage uses `$XDG_STATE_HOME/foxguard/tui` (or
`~/.local/state/foxguard/tui`) on Linux, Application Support on macOS, and
`%LOCALAPPDATA%` on Windows. Atomic writes and revision checks prevent one terminal
from silently overwriting another. Storage errors leave local changes visibly
**UNSAVED**. In Shift+F, `w` retries saving, `r` explicitly reloads from disk, and
Shift+R confirms a backup-and-reset of the current project/mode. Reload/reset can
discard unsaved changes; reset preserves the previous on-disk bytes, not unsaved
marks. Review storage contains fingerprints and filter settings, not source code.

Exports include the current scan's results, not just the visible filtered rows,
and are written to the current working directory. Existing regular files require
an explicit `y` confirmation; Esc cancels. Writes are atomic and destination
symlinks, including dangling links, are rejected.

Use `foxguard tui --baseline .foxguard/baseline.json .` to review a saved
baseline comparison. Unlike CLI suppression, terminal review retains current
findings and separates **introduced**, **recurring**, and **resolved** entries.
Resolved means absent from the current scan's output, not verified remediation:
compare equivalent scope, rules, and thresholds. Baseline entries written by this
version also carry a line-insensitive `stable_fingerprint` (rule, file,
whitespace-normalised snippet, description), so inserting lines above a
finding does not make it new. Older baselines (positional fingerprint only)
still load and match as before; re-run `foxguard baseline` to add the stable
fingerprints. Editing the flagged code itself, or moving it to another file,
still appears as introduced plus resolved. Resolved rows are read-only historical metadata; only search applies,
and `v` expands their scrollable details. Switch back to a current-finding category
to triage or export the current scan.
Git Diff remains a separate comparison against a branch.

## Language Coverage

| Language | Built-in rules | Taint tracking | Framework-aware rules |
|----------|:-:|:-:|---|
| JavaScript / TypeScript | Yes | Yes | Express, Next.js |
| Python | Yes | Yes | Django, Flask, FastAPI |
| Go | Yes | Yes | Gin |
| Kotlin | Yes | Yes | Spring |
| Java | Yes | Yes | Spring |
| Ruby | Yes | Yes | Rails |
| PHP | Yes | Yes | Laravel |
| Rust | Yes | -- | -- |
| C# | Yes | Yes | .NET |
| Swift | Yes | Yes | iOS |
| Haskell | Yes | -- | Cardano seed rules |
| Groovy (Gradle, Jenkinsfile, Grails) | Yes | -- | Jenkins pipelines |
| FreeMarker (`.ftl`, `.ftlh`), JSP (`.jsp`, `.jspf`, `.tag`) | Yes (text-based) | -- | Template XSS, injection, inclusion |

Taint tracking also covers C, Bash, and Solidity. Config, manifest, and external-rule scans cover Dockerfile, Nginx, Apache, HAProxy, HCL/Terraform, YAML/JSON/XML/HTML, C via Semgrep YAML/Coccinelle, and more.

## Security Modes

```sh
foxguard sca .
foxguard pqc .
foxguard --rules ./semgrep-rules .
```

SCA supports `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, and `Pipfile.lock`. The PQC audit is a two-sided scorecard: it flags quantum-vulnerable primitives (RSA, ECDSA/DSA, ECDH/DH) with CNSA 2.0 migration deadlines, and it also detects post-quantum algorithms already in use (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, and hybrids like X25519MLKEM768) as informational, quantum-resistant inventory — reporting a migration-readiness percentage. Both sides export to a CycloneDX 1.6 CBOM, where post-quantum algorithms appear as quantum-resistant assets rather than vulnerabilities.

## Configuration

foxguard auto-discovers `.foxguard.yml` from the scan path upward.

```yaml
scan:
  baseline: .foxguard/baseline.json
  disable_rules: [py/no-eval]

secrets:
  exclude_paths: [fixtures, testdata]
```

Suppress an accepted finding inline with `// foxguard: ignore[rule-id]`.

## Documentation

Start with the [documentation index](./docs/README.md). Key references: [architecture](./docs/architecture.md), [Semgrep/OpenGrep compatibility](./docs/compatibility.md), and the [release runbook](./docs/releasing.md).

## Benchmarks

| Repo | LoC | foxguard | Semgrep | Speedup |
|------|-----|----------|---------|---------|
| express | 15K JS | 0.28s | 6.09s | **22x** |
| flask | 14K Py | 0.33s | 6.51s | **20x** |
| gin | 18K Go | 0.50s | 4.95s | **10x** |
| sentry | 1.3M Py | 35s | 194s | **5x** |

Reproduce with `./benchmarks/run.sh`; results vary by machine. See [`benchmarks/README.md`](./benchmarks/README.md).

## Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for rule authoring, tests, and development setup.

## License

Apache-2.0 -- [0sec Labs](https://0.security). See [`LICENSE`](./LICENSE) and [`THIRD-PARTY-LICENSES.md`](./THIRD-PARTY-LICENSES.md).
