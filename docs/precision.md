# Precision and false-positive methodology

> Status: 2026-09-17. Source behavior; release and hosted deployment are separate.

This document describes how foxguard measures rule precision, how the built-in
rules are classified, and the known false-positive patterns we have seen and
tuned for. It is the honest, technical counterpart to the marketing-facing
coverage table in the [README](../README.md).

It is also the document [issue #9](https://github.com/0sec-labs/foxguard/issues/9)
asks for: rather than publishing a single global "precision number" without
context, we publish a per-rule tier classification, a labeled OSS precision
corpus, and an explicit list of the false-positive patterns we already know
about.

If you want the one-line version: foxguard rules fall into three tiers — tight
structural matches, intentionally-loud conservative sink rules, and
heuristic/regex-based rules — plus a fourth taint-based tier that trades recall
for precision. The labeled corpus is intentionally small and reviewed rather
than broad and unlabeled; use it as a regression baseline, not as a universal
claim about every repository.

## Section 1: Methodology

foxguard measures rule quality with four artifacts that all live in the repo:

1. **Positive fixtures** under `tests/fixtures/vulnerable_*.{py,js,rs,...}`
   and `tests/fixtures/vulnerable.{py,js,go,rs,java,php,rb,cs,swift}`. These
   are hand-crafted files with one vulnerable flow per function. Every handler
   should fire exactly once for the rule it targets. The integration tests in
   `tests/` assert that: if a positive fixture stops matching, CI fails. This
   is our **recall floor**.

2. **Negative fixtures** under `tests/fixtures/safe*.{py,js,go}`,
   `tests/fixtures/safe_py_taint.py`, `tests/fixtures/safe_js_taint.js`, and
   `tests/fixtures/safe_py_aliases.py`. These contain patterns that *look*
   dangerous but are not — for example, Django settings that read
   `SECRET_KEY` from `os.environ`, SQL-ish strings with no interpolation, or
   import aliases that rename safe functions. The integration tests assert
   these produce **zero findings**. This is our **precision floor** for the
   patterns we already know about.

   Sitting between the one-function-per-case positive fixtures and the real-
   world corpus scans is a **realistic test corpus** under
   `tests/fixtures/realistic/`. Each file there is a small-but-complete
   vulnerable application for one supported framework (Flask, Django,
   FastAPI, a CLI tool, Express, Next.js, Hono) with idiomatic routing,
   helper functions that exercise interprocedural propagation, and 2–3
   explicitly-labelled `NEAR MISS` functions per file whose patterns the
   engine might be tempted to flag but should not. The integration test
   `tests/realistic_fixtures.rs` pins the exact total finding count and the
   exact count per taint rule for every file. Any rule addition or engine
   change that shifts these counts forces explicit acknowledgement — which
   is how we catch end-to-end precision regressions that neither the
   single-function fixtures nor the public corpus scan would notice.

3. **Labeled OSS precision corpus.** `benchmarks/precision/corpus.toml` pins
   Express, Flask, Echo, and OWASP Juice Shop by full commit SHA. Every current
   foxguard finding in those scan scopes has a row in
   `benchmarks/precision/labels.jsonl` with one of `true_positive`,
   `false_positive`, or `unsure`, plus a one-line review justification. Run:

   ```sh
   ./benchmarks/precision/run.sh --check
   ```

   The command clones the corpus, scans it, joins findings to labels, and
   writes `benchmarks/precision/results/summary.md` plus machine-readable
   `summary.json`. The blessed snapshot in
   `benchmarks/precision/expected.json` currently covers 48 findings:
   16 true positives, 32 false positives, 0 unsure. Reviewed precision is
   **33.3%** and reviewed noise is **66.7%** on this seed corpus. That number is
   deliberately not softened: it shows the noisy rule families we need to fix,
   especially broad path traversal, hardcoded-secret, and framework-helper
   heuristics.

   CI validates the corpus metadata on every PR, and the scheduled
   `.github/workflows/precision-nightly.yml` run executes the full corpus,
   uploads the dashboard artifact, and fails if reviewed precision drops or
   reviewed noise rises beyond the thresholds in `corpus.toml`.

4. **Real-world corpus scans.** We have run foxguard against the latest HEAD of
   Express, Flask, Gin, Laravel, Rails (actionpack), Spring Petclinic, and a
   Next.js starter — 799 files, 369 findings, 0.86 seconds total. Numbers and
   per-repo breakdown are in the blog post
   [*I scanned Express, Flask, Rails, Gin, and Laravel for security
   issues*](https://foxguard.dev/blog/scanning-top-frameworks). That scan is
   the basis for the tier classifications in Section 2 — rules that produced
   review-worthy findings on framework source code versus rules that stayed
   silent are what informed the tight/conservative/heuristic split.

### Metrics we track

- **Recall on positive fixtures:** `(# findings on positive fixture) /
  (# expected findings)`. For well-constructed fixtures this is 1.0, and CI
  fails if it drops. This does **not** measure recall on real code — a hand-
  crafted fixture is not a representative corpus.
- **Reviewed precision on the labeled corpus:** `TP / (TP + FP)` over labels in
  `benchmarks/precision/labels.jsonl`, excluding `unsure` from the denominator.
  The current seed-corpus snapshot is 33.3% reviewed precision and 66.7%
  reviewed noise. This is a regression baseline, not a global product claim.
- **False-positive footprint on broader real code:** the count of findings our
  engineers reviewed on the seven-framework corpus and classified as "not a
  real issue." Section 3 lists every false-positive *pattern* we found and
  fixed; the labeled precision corpus is now the durable place to track these
  classifications over time.
- **Noise ratio:** findings in test/example/vendored directories versus
  findings in production code. foxguard ships a built-in noise filter in
  `src/engine/scanner.rs` that skips `vendor/`, `node_modules/`,
  `__fixtures__/`, `__mocks__/`, `dist/`, `build/`, `.next/`, `coverage/`,
  and `.cache/`, and also skips `.min.js`/`.min.css` files and any file whose
  first line is longer than 1000 characters (a minified-bundle heuristic).
  This is the single biggest FP-reduction lever and it runs by default.

### What this methodology is not

It is not a universal precision claim for all codebases. The labeled corpus is
a pinned, reviewed seed set designed to catch regressions and expose noisy rule
families. It will grow over time, but users should still treat the per-rule tier
classification and the known false-positive notes as the context for deciding
which rules to gate in their own repositories.

## Section 2: Rule classifications

Every built-in rule is placed in one of four tiers based on how its
implementation decides to fire. The tier is a property of the *rule design*,
not of a measured FP rate. The rule IDs below are the exact identifiers
emitted in foxguard's output and match the strings in `src/rules/*.rs`.

### Reporting profiles

`--profile default` omits findings in recognized test sources below the scan
root and these review checks:

- `rs/no-unwrap-in-lib` and `rs/unsafe-block`. Independent operations such as
  `rs/transmute-usage` on the very same line are still reported.
- `rs/no-path-traversal` when tagged `path-construction` (storage or return)
  or `options-path` (a field of a typed options parameter converted for a
  helper, without a visible filesystem operation).
- `js/no-ssrf` for a destination selected from `process.env` with no fallback
  or a fixed fallback, and `bash/taint-path-traversal` when all direct calls
  supply literal arguments and only a configurable executable could dispatch
  to the helper. These are review judgments, not proof that configuration is safe.
- `fixed-helper` on path and URL checks in Rust, Python and JavaScript:
  all visible direct calls to a file-local helper supply fixed values for
  the relevant parameters, or a simple helper returns a fixed value.
  Mixed callers, callback escapes, ambiguous bindings and recursive cycles
  keep the warning. Python considers private helpers and standalone scripts;
  public Rust functions and exported JavaScript declarations stay visible.
  This is same-file evidence, not a guarantee about other callers. Independent
  taint findings are not filtered by these summaries.
- `configured-url` also covers JavaScript helpers that select a named CLI
  option from `process.argv` with a literal HTTP(S) fallback. A command-line
  override can still change the destination. Use strict when the invoking
  user or orchestration system isn't trusted.
- Bash path and URL checks use argument positions shared by every observed
  invocation of a script helper. A quoted scalar preserves later positions;
  a glob, unquoted expansion or `"$@"` does not. Strict retains these
  additional `fixed-helper` cases, including literal curl/wget arguments.
- `hygiene/*` and the bundled `semgrep/cardano-haskell/partial-function`
  and `semgrep/cardano-haskell/lazy-eval-dos` checks.

`--profile strict` includes these checks. Test findings are tagged `test-code`
and lowered to `low` unless `scan.test_code` is configured. Explicit `low` or
`keep` includes test sources in either profile; `skip` removes them from both.
A single-file scan does not infer test status from parent directories.
External rules, `scan.enable_rules` and rules with `scan.severity_overrides`
are explicit requests, not hidden by the profile. Other filters still apply.
A smaller report is not evidence that the omitted findings were false positives.

For `js/no-eval`, default groups matching locations in byte-identical files
with the same basename. `mirror:<path>` tags and scan notices identify the
other copies. Strict lists every location. Baselines record and match each
path separately before grouping; taint traces are never merged across files.

### Source confidence for paths and URLs

`--show-confidence` displays the score. JSON and SARIF include both the
score and a `source:*` tag. These are review priorities, **not probabilities**
or proof that a value is safe. Severity is unchanged.

| Source tag | Confidence cap | Evidence |
|---|---:|---|
| `source:request` | 1.00 | Recognized request fields, including aliases |
| `source:external` | 0.95 | Standard input or a shell data source such as `curl` |
| `source:unknown` | 0.70 | Unresolved expressions, ordinary parameters, or mixed unknown inputs |
| `source:cli` | 0.45 | Command-line arguments, typed options, or top-level shell parameters |
| `source:environment` | 0.40 | Environment configuration with known keys |
| `source:internal` | 0.30 | Fixed values, including fixed helper arguments or returns |

This applies to the JavaScript/TypeScript, Python and Rust `no-path-traversal`
and `no-ssrf` checks and the two corresponding Bash taint checks. A mixed
expression keeps the strongest recognized input. On one line, equal-severity
findings of the same rule prefer visible operations, then higher confidence. Existing taint hop limits
and lower scores still apply.

Default moves configuration-only JavaScript and Python URL checks and
read-only file access to strict. **No global confidence cutoff is applied**:
writes, deletions, direct Rust file access and independent taint evidence
remain visible. Strict is appropriate when callers can influence flags or
deployment configuration. An explicit `--min-confidence` applies to both
profiles; e.g. `foxguard --profile strict --min-confidence 0.7 .` excludes
lower-scored findings across all rules, including those outside this table.

### Tier 1 — Tight (structural match on a specific shape)

These rules match a very specific AST or configuration shape where a positive
match is almost always a real issue. Expected FP rate is low.

**JavaScript / TypeScript**

- `js/jwt-none-algorithm` — flags `algorithm: 'none'` in a `jsonwebtoken`
  options object. The shape is unambiguous.
- `js/jwt-hardcoded-secret`, `js/jwt-ignore-expiration`,
  `js/jwt-decode-without-verify`, `js/jwt-verify-missing-algorithms` — all
  structural matches on `jsonwebtoken` call shapes.
- `js/express-no-hardcoded-session-secret`,
  `js/express-cookie-no-secure`, `js/express-cookie-no-httponly`,
  `js/express-cookie-no-samesite`,
  `js/express-session-saveuninitialized-true`,
  `js/express-session-resave-true` — all match on Express
  `session()`/`cookie()` option objects with a specific key/value.
- `js/no-cors-star` — `cors({ origin: '*' })` or equivalent.

**Python**

- `py/django-secret-key-hardcoded`, `py/flask-secret-key-hardcoded` —
  assignment to `SECRET_KEY` with a string literal, excluding values that
  come from `os.environ`/`os.getenv`.
- `py/flask-debug-mode`, `py/no-debug-true` — `app.run(debug=True)` and
  `DEBUG = True` at module scope.
- `py/session-cookie-*`, `py/csrf-cookie-*`, `py/wtf-csrf-*`,
  `py/django-allowed-hosts-wildcard`, `py/secure-ssl-redirect-disabled`,
  `py/csrf-exempt` — all structural matches on Django/Flask-WTF config keys.

**Rust**

- `rs/tls-verify-disabled` — `danger_accept_invalid_certs(true)` in reqwest
  or `danger().set_certificate_verifier(...)` in rustls.
- `rs/transmute-usage` — any call to `std::mem::transmute`. Rare enough in
  real code to be worth flagging on sight.

**Go**

- `go/gin-no-trusted-proxies` — `SetTrustedProxies(nil)` on a Gin engine.
- `go/insecure-tls-skip-verify` — `InsecureSkipVerify: true` in a
  `tls.Config` literal.
- `go/net-http-no-timeout` — `http.Server{...}` struct literal with no
  `ReadTimeout`/`WriteTimeout` field.

**Java**

- `java/spring-csrf-disabled`, `java/spring-cors-permissive` — structural
  matches on Spring Security builder calls.
- `java/no-xxe` — specific parser factory configurations.

**C#**

- `cs/no-xxe`, `cs/no-cors-star` — structural matches on
  `XmlReaderSettings`/`UseCors` call shapes.

**PHP**

- `php/no-extract` — any call to `extract()` on a superglobal.

**Swift**

- `swift/no-tls-disabled`, `swift/no-insecure-transport`,
  `swift/no-insecure-keychain` — configuration-value matches on
  `URLSessionConfiguration`, `NSAppTransportSecurity`, and Keychain
  attribute dictionaries.

Rationale: a match here requires the user to have written out the specific
dangerous shape. The regex-or-pattern surface is narrow enough that benign
code almost never looks like this.

### Tier 2 — Conservative (intentional high-recall sink rules)

These rules fire on *any* occurrence of a dangerous primitive, with no
attempt to decide whether the data is user-controlled. They are deliberately
loud. The point is recall: you will get a finding every time the primitive
is used, and it is the reviewer's job to decide whether that use is safe in
context. In exchange, you get zero false negatives on the primitive itself.

- `py/no-eval`, `py/no-pickle`, `py/no-yaml-load` — any call to `eval`,
  `pickle.loads`, `yaml.load` (without `SafeLoader`). Alias-aware via
  `ImportAliases`.
- `rs/unsafe-block` — every `unsafe { }` block. An adjacent `// SAFETY:`
  explanation makes this a low-severity review notice (`documented-unsafe`),
  not proof of safety. Independent findings such as `transmute` keep their severity.
- `rs/no-unwrap-in-lib` — `.unwrap()` and `.expect()` in library code,
  except direct `write!` / `writeln!` into a visible local `String` and
  `Regex::new` with a literal the scanner successfully compiles within its
  limits. File writes, unknown writers, dynamic and invalid regexes still warn.
- `php/no-eval`, `php/no-unserialize`, `php/no-preg-eval`,
  `php/no-file-inclusion` — any occurrence of the dangerous primitive.
- `rb/no-eval` — `eval` and `instance_eval` calls. `class_eval`/`module_eval`
  are deliberately excluded (see Section 3).
- `java/no-unsafe-deserialization` — `ObjectInputStream.readObject` and `readUnshared` on any
  stream that has no recognised class check (see the hardening audit below).
- `cs/no-unsafe-deserialization` — `BinaryFormatter` / `NetDataContractSerializer`.
- `swift/no-eval-js` — `WKWebView.evaluateJavaScript`.

Rationale: if you use one of these primitives, you own the review. foxguard
will not pretend to know whether the input is sanitized. The rule doc string
says "avoid" or "review" rather than "this is definitely a bug."

### Tier 3 — Heuristic (pattern- or regex-based, context-dependent)

These rules match on patterns that *correlate* with bugs but need human
context to confirm. They are where most known false positives live.

- `js/no-sql-injection` — requires a SQL keyword followed by SQL structure
  (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`,
  `DROP/ALTER/CREATE TABLE`) in the literal, plus string concatenation or
  template interpolation. `EXEC`/`EXECUTE` additionally require the expression
  to be the SQL argument of `.query()`, `.execute()`, or `.raw()`; the same
  words in shell commands are not SQL evidence. See commit `13ea1ae` — earlier
  versions matched `res.send('delete ' + name)` and were retightened.
- `py/no-sql-injection`, `go/no-sql-injection`, `rb/no-sql-injection`,
  `php/no-sql-injection`, `java/no-sql-injection`, `cs/no-sql-injection`,
  `rs/no-sql-injection`, `swift/no-sql-injection` — same family, same
  limitation: without taint we cannot tell whether the interpolated value is
  user-controlled. `java/no-sql-injection` looks only at the SQL text (the
  first argument) of JDBC, JPA and Spring `JdbcTemplate` /
  `NamedParameterJdbcTemplate` calls, follows a local variable or
  `StringBuilder` assembled earlier in the same method when the text comes
  from a method parameter (request reads in the same method are left to
  `java/taint-sql-injection`), and treats
  `ALL_CAPS` constants and numeric, boolean, date and UUID values as safe, so
  values bound to `?` placeholders never fire.
  Python requires actual interpolation for f-strings. `EXEC`/`EXECUTE`
  alone count as SQL only in the statement argument of a recognized database
  call; a standalone `EXEC` string built before the call can be missed.
- `js/no-hardcoded-secret`, `py/no-hardcoded-secret`, and the per-language
  equivalents — regex on variable names (`password`, `secret`, `api_key`,
  `token`, `auth`, `credential`, `private_key`) assigned to string literals
  of length ≥ 4. Matches test fixtures with `password = "hunter2"` as
  intended; will also match legitimate constants named `*_TOKEN_HEADER` or
  `API_KEY_PARAM` that hold a parameter *name* rather than a value.
- `js/no-xss-innerhtml`, `js/no-document-write`, `js/no-unsafe-format-string`
  — flag dangerous DOM sinks without deciding whether the argument is
  tainted.
- `js/no-command-injection`, `py/no-command-injection`, and the per-language
  equivalents — flag dynamic commands, not only tainted ones. JavaScript
  recognizes literal `const` commands and direct Node `process.execPath`
  launches with fixed arguments or a literal script. Dynamic eval arguments
  and unknown shell options prevent the Node exemption.
- `js/no-ssrf`, `py/no-ssrf`, `go/no-ssrf`, `rs/no-ssrf`, etc. — flag HTTP
  client calls with non-constant URL arguments. JavaScript also recognizes
  a fixed `new URL` passed directly or via a first-use `const`, including
  `.href` and `.toString()`. A dynamic first argument can replace the base.
- `js/no-path-traversal`, `py/no-path-traversal`, etc. — flag filesystem
  calls with path concatenation. Python checks local assignments, literal
  f-string fields and constant `Path` expressions; a same-named variable
  in another function is not evidence of a fixed path.
  Rust skips direct lexical inspections like `Path::new(input).file_name()`
  and immutable local string literals. Paths stored in a field or returned
  directly are low-severity review notices (`path-construction`); dynamic
  paths used for I/O or joined to other paths keep their normal severity.
- `bash/taint-path-traversal` — a quoted scalar count after a leading `head`
  or `tail` count option isn't a path. In scripts with a shebang, a helper's
  leading arguments are treated as fixed when all observed calls supply
  literal words. A literal EXIT cleanup does not invoke the helper. Arbitrary
  indirect commands, `source`, `eval` and exported helpers block inference.
  Calls from other files are not tracked.
- `js/no-prototype-pollution`, `js/no-unsafe-regex` — AST patterns that
  correlate with bugs but require reviewer judgement.
- `py/no-weak-crypto`, and `*/no-weak-crypto` family — flag `md5`, `sha1`,
  `DES`, `RC4`. False positive on legitimate non-security uses (content
  addressing, cache keys, Git-compatible hashing).
  Java is the exception: `java/weak-hash` (CWE-328) and `java/no-weak-crypto`
  (CWE-327) resolve a constant algorithm name (literal, `static final`
  constant, single-assignment local, `+` concatenation) and report only when
  it is broken. A name that is not a constant is not reported, and neither is
  one read from configuration such as `props.getProperty("alg", "SHA-256")`:
  the literal there is a fallback, not the algorithm in use.
- `hygiene/java-weak-random` (CWE-330, low) — `new java.util.Random()` and
  `Math.random()` outside test sources. Hygiene, not a vulnerability claim:
  it is only a problem where the value guards something. Included in strict.

Rationale: these rules answer "is a dangerous primitive used with
non-constant input?" Without flow analysis we cannot answer the stronger
question "is that input user-controlled?" The taint rules below are the
precision-focused alternative.

### Tier 4 — Taint (flow-sensitive, precision-first)

These rules reuse the intraprocedural taint engine documented in
[docs/taint-tracking.md](./taint-tracking.md). They fire only when the engine
can prove a flow from a known source (e.g. `request.args.get`, `req.body`)
into a known sink (e.g. `pickle.loads`, `innerHTML`) within a single function
body, with no intervening sanitizer. They have **near-zero false positives
within their scope** but higher false negatives than their conservative
counterparts — anything interprocedural, cross-file, or involving a flow
shape the engine does not model will be missed.

Python source coverage spans Flask, Django, and FastAPI/Starlette request
attributes, plus common CLI-tool inputs (`sys.argv`, `sys.stdin`, `input()`,
`os.environ`, `os.getenv`). Handler parameters named `request` or `req` are
treated as implicit sources. See `python_taint_sources()` in
`src/rules/python_taint.rs` for the canonical list.

- `py/taint-pickle-deserialization`
- `py/taint-eval`
- `py/taint-command-injection`
- `py/taint-ssrf`
- `py/taint-yaml-load`
- `py/taint-sql-injection`
- `js/taint-xss-innerhtml`
- `go/taint-command-injection`
- `go/taint-sql-injection`
- `go/taint-ssrf`

Go source coverage spans net/http handler parameters (`r`, `req`,
`request`), Gin `*Context` methods (`c.Query`, `c.PostForm`, `c.Param`,
`c.GetHeader`, `c.FormValue`, ...), Echo `c.QueryParam`, Fiber
`c.Params` / `c.Query`, and generic `os.Getenv` / `os.Args`. The
engine propagates taint through method calls on tainted receivers,
`fmt.Sprintf` wrapping, `+` string concatenation, one-level selector
and index chains, and Go's native multi-return destructuring
(`a, b := f()`). Interprocedural return summaries are computed per
file and keyed by function / method simple name. See
`go_taint_sources()` in `src/rules/go_taint.rs` for the canonical
source list and `docs/taint-tracking.md` for the full scope.

The taint rules and the Tier-2 conservative rules are meant to coexist. If
you want loud-and-safe, keep the Tier-2 rules on. If you want
quieter-and-precise on a subset of classes, rely on the taint rules. Both
run by default.

## Section 3: Known false-positive patterns

These are patterns we have seen produce false positives and have explicitly
tuned for. Every item here is verifiable in the code or the git log.

- **SQL injection on plain English.** Earlier versions of
  `js/no-sql-injection` flagged `res.send('delete ' + name)` because
  `delete` is a SQL keyword. Fixed in commit
  [`13ea1ae`](https://github.com/0sec-labs/foxguard/commit/13ea1ae) by
  requiring a full SQL structure in the regex (`SELECT ... FROM`,
  `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`, `DROP TABLE`, etc.) rather
  than a bare keyword. See `src/rules/javascript.rs` around the
  `NoSqlInjection` rule.
- **Minified JavaScript fixtures.** Bundled jQuery-style
  `!function(e){...}(...)` triggered `js/no-command-injection` and
  `js/no-eval` because the bundles genuinely contain `eval`/`Function`. We
  skip `.min.js` files and files whose first line exceeds 1000 characters
  (see `is_noise_path` and `is_minified` in `src/engine/scanner.rs`).
- **Rails metaprogramming.** `class_eval` and `module_eval` are standard
  Ruby metaprogramming used by Rails, ActiveRecord, and every halfway-serious
  Ruby gem. `rb/no-eval` only flags `eval` and `instance_eval`
  (`src/rules/ruby.rs` around line 86).
- **Django `SECRET_KEY` from the environment.**
  `py/django-secret-key-hardcoded` and `py/flask-secret-key-hardcoded` do
  not fire when the RHS is a call to `os.environ.get`, `os.getenv`, or a
  subscript of `os.environ`. The negative fixture
  `tests/fixtures/safe.py` covers this.
- **Test/example/generated code.** foxguard's default noise filter skips
  `vendor/`, `node_modules/`, `__fixtures__/`, `__mocks__/`, `dist/`,
  `build/`, `.next/`, `coverage/`, `.cache/`, plus `.min.js`/`.min.css`
  files and any file that looks minified by the first-line-length heuristic.
  This is the single biggest source of noise in a default scan and it is on
  by default. Users who want to scan these paths can pass them explicitly.
- **Import aliases.** `py/no-pickle` and friends are alias-aware
  (`src/rules/python_aliases.rs`). `from pickle import loads as deserialize`
  followed by `deserialize(x)` fires the rule; `from safe_module import loads`
  followed by `loads(x)` does not.
- **JavaScript and TypeScript credential metadata.** The secret rule recognizes
  matching `REDACTED_*` sentinel values, structured model identifiers used only
  in comparisons with model inputs, and lowercase field-name pattern data used
  only by an unshadowed, unmodified `RegExp`. A metadata suffix alone is not
  enough. Credential-shaped values, other consumers, and mutations retain the
  finding. Test files receive no automatic credential exemption. See
  `tests/fp_secret_names.rs`.
- **JavaScript and TypeScript fixed destinations.** The SSRF rule accepts
  path or query interpolation and concatenation after a fixed HTTP(S)
  authority or an unambiguous origin-relative path such as `/api/`.
  `//host` and `/${input}` do not establish a fixed destination. Aliases
  must be immutable and resolve in the closest lexical scope.
  Dynamic authorities, mutable bindings, shadowing, and arbitrary
  method calls remain reported. This does not establish redirect safety or
  runtime authorization. See `tests/js_ssrf_precision.rs`.

- **Java flow veto: constants and helpers.** The Java sink rules ask a small
  flow-sensitive interpreter (`src/rules/java_flow.rs`) whether every sink
  argument is provably built from constants; if so the finding is dropped.
  Two rules decide what counts as a constant:
  - An UPPER_SNAKE identifier is a constant only when it resolves to a
    `static final` field (or an interface field, enum constant or by-name static
    import) of an enclosing class in the same file, with a safe initialiser.
    Method parameters, lambda, catch and loop variables, locals, and any name
    declared in the enclosing method shadow it, so
    `void run(@RequestParam String USER_INPUT)` is request data. A constant
    declared in another file (including an inherited one) is unknown, not safe.
  - `Helper.method(args)` with only safe arguments is read from the helper's
    body when `Helper` is declared in the scanned file (a body that reads a
    `ThreadLocal`, a static field, `RequestContextHolder` or any source is
    unknown). Calls on request-context holders (`RequestContextHolder`,
    `SecurityContextHolder`, `LocaleContextHolder`, `MDC`, ...) and accessors of
    per-request state (`getAttribute`, `getSession`, `getAuthentication`, ...)
    are never trusted.

  **Cross-file helpers are unknown (sound default).** A call to a project
  helper whose class is not declared in the scanned file is never assumed safe
  just because its arguments are safe: its body is not available, so it may
  ignore its arguments and read request, thread or static state
  (`Helper.currentInput()` with `Helper` in another file is reported). Only
  JDK and well-known library types (`java.*`, `javax.*`, `org.apache.*`,
  `org.springframework.*`, and similar) are taken as functions of their
  arguments.

  **What this costs.** Extra false alarms on code that routes constants through
  helper factories declared in other files. On the shared Java benchmark scorer
  true positives are unchanged (1319) and false positives rise from 66 to 164
  (full score 0.882 to 0.808; cmdi 0.689 to 0.321, xss 0.900 to 0.804,
  pathtraver 0.776 to 0.687, sqli 0.938 to 0.860, ldapi 0.889 to 0.858, xpathi
  0.933 to 0.883), because that benchmark's own helper classes are separate
  files. The extra alarms are an intended hand-off: the verification step that
  follows a scan is the place to prune them, since a suppressed real finding
  cannot be recovered later.

  **The old behaviour still exists.** `TRUST_UNRESOLVED_PROJECT_HELPERS` in
  `src/rules/java_flow.rs` is `false`; setting it to `true` restores the
  assumption and the lost precision, at the risk of hiding a real finding
  behind a state-reading helper. It is a build-time constant, not a user-facing
  option. A per-method "safe when its arguments are safe" summary resolved
  across files would remove most of the cost for whole-project scans and is the
  intended follow-up. See `tests/fixtures/java_cross_file_helper/`.

- **Java qualified constants and argument injection.** `Type.NAME` is a
  constant only when `Type` resolves to a class whose declaration the scan can
  read: one declared in the scanned file with a `static final` field of that
  name and a safe initialiser, one of the project's other files (see the next
  paragraph), or a JDK or well-known library type (`File.separator`,
  `StandardCharsets.UTF_8`, `Integer.MAX_VALUE`, `TimeUnit.SECONDS`). Anything
  else is unknown, because that class may declare it as a public static that
  request data is assigned to (`exec(OtherState.USER_COMMAND)` is reported).
  Before the cross-file reading below, this cost false positives only on the
  shared Java benchmark scorer (full score 0.808 to 0.762, FP 164 to 225, TP
  unchanged), the benchmark's helper classes being separate files. A fixed
  non-shell program (`exec(new String[] {"ls", arg})`) no longer suppresses the
  command rule, because the argument can still be read as an option (`find
  -exec`, `tar --checkpoint-action`, `git -c`, `curl -o`). It is reported as
  `java/taint-argument-injection` (CWE-88, medium); the benchmark has no such
  flows, so the measured cost is zero.

- **Java constants declared in other files.** The scanner indexes the types and
  fields of every scanned Java file (`src/rules/java_index.rs`) and the flow
  interpreter reads `Type.NAME`, a name imported with `import static` and a
  name inherited from a scanned supertype from it. A field is a constant only
  when all of these hold: the class resolves to exactly one scanned class from
  the reading file (a single-type import, the same package, one wildcard import
  that provides it, or a qualified name; a type declared in the reading file
  wins; a name provided by two wildcard imports, a name that resolves to no
  scanned class, and a name that an unreadable file may also declare are
  unknown); the field is `static final`, an interface field or an enum constant
  of an immutable value type (a string, a primitive or its box, `File`, `Path`;
  arrays, collections and builders stay unknown); its name is not assigned,
  incremented or compound-assigned anywhere in the scanned project (the check
  is by simple name, so it errs toward unknown); exactly one declaration is
  found through the supertypes; and its initialiser is safe when read in the
  declaring file (with that file's imports), within a nesting depth of four and
  with cycle detection. A non-final field, a blank final set in an initialiser
  block, an initialiser that calls a project helper or reads the environment,
  and a constant built from one of those are unknown. The initialiser uses the
  same evaluator as same-file constants, so the trusted-JDK-call assumption of
  the audit table below applies: `System.getProperty("user.dir") +
  File.separator` is a constant. A scan that sees only some of the project's
  files (a diff scan) resolves only what it sees; the rest stays unknown. On
  the shared benchmark scorer, with the helper classes scanned alongside the
  tests, path traversal goes from 0.235 to 0.709 (FP 88 to 24, TP unchanged)
  and the full score from 0.762 to 0.811. The remaining false alarms there are
  flows through reflection-built helper objects and a `getFD()` chain, not
  constants. See `tests/fixtures/java_cross_file_constants_safe/` and
  `..._vulnerable/`.

### Java flow veto: suppression audit

Every place the Java rules may drop a sink or treat a value as safe, with the
assumption it rests on and a concrete flow it would miss.

| Heuristic | Sound? | Assumption kept / what is missed |
|---|---|---|
| UPPER_SNAKE names | Yes (fixed) | Only a `static final` field of an enclosing class, interface field, enum constant, name inherited from a scanned supertype, or by-name static import; parameters and any declared name shadow it. A static import of a scanned class is read from that class; one of a class outside the scan is assumed to be a library constant. Missed: a name statically imported from an unscanned class that a project module fills with request data. |
| `Type.NAME` / library fields | Yes (fixed) | Library types are assumed to hold no request data in static fields. Missed: a library singleton someone mutated at startup from request data. |
| `Type.NAME` of a class in another scanned file | Assumption | Constant when the class is unambiguous, the field is `static final` (or interface field or enum constant) of an immutable value type, the name is never assigned in the scan and the initialiser is safe (see above). Assumption: no reflection, no other language and no unscanned code writes the field, and the initialiser's trusted JDK calls return fixed values. Missed: `public static final String DIR = System.getProperty("app.dir")` where startup code sets `app.dir` from request data; an unscanned file that declares a same-named class in the same package. |
| Same-file static helper body | Yes | The body is interpreted with the caller's argument values; unknown calls inside stay unknown. |
| Unqualified / `this.` helper | Yes (fixed) | Resolved only to a private, static or final method (or one in a final class) of the innermost enclosing class that declares it; an overridable method may be replaced by a subclass in another file and is unknown. |
| Helper in another file | Yes (default) | Unknown; extra alarms only. `TRUST_UNRESOLVED_PROJECT_HELPERS = true` restores the old assumption: missed `exec(Helper.currentInput())`. |
| JDK / library static call with safe arguments | Assumption | Result depends only on the arguments. Missed: `System.getProperty("x")` where the property was set from request data; `Files.readString` style reads are listed as external input and stay unknown. |
| External-input and request-context lists | Partly | A denylist of method names (`getenv`, `readLine`, `lines`, `getAttribute`, `getSession`, ...). A reader not on the list, called on a value proven safe, is treated as safe. Missed: `new Foo("const").fetch()` is already unknown, but `Library.fetch("const")` of an unlisted name is trusted. |
| Request-context holders | Yes | `RequestContextHolder`, `SecurityContextHolder`, `LocaleContextHolder`, `MDC` and similar are never trusted. A holder not on the list is a library call (see above). |
| Constant folding | Yes (fixed) | Strings are not compared with `==` (reference semantics) and ints that leave the 32-bit range are not folded. Missed: none known. |
| Clean reassignment (taint engine) | Yes (fixed) | Hides taint only from statements after a straight-line reassignment: not before it, not when the assignment sits under a branch, loop, `try`, handler, ternary or short-circuit operand, and not across a loop back edge. |
| Clean reassignment (flow interpreter) | Yes (fixed) | Branches of `?:`, `&&` and `||` run on copies and are joined. Fields are not tracked at all: a call between the write and the read may change them. |
| Collections (`add`/`put`/`get` by constant index) | Yes | A collection handed to another call, aliased, or modified by an unmodelled method stops being tracked. Taint added through `add`/`put`/`append` is propagated. |
| Fixed program at argument 0 | Yes (fixed) | Reported as argument injection instead of suppressed. A program on the shell-like list (`sh`, `env`, `python`, `ssh`, ...) stays command injection. Not covered: a program that is not a literal. |
| `arg_indices` (SQL text, LDAP filter, XPath text only) | Assumption | Bound values are data. Missed: a driver or API where a later argument is also interpreted as query text (for example a `PreparedStatementCreator`, or a custom `search` overload). |
| Wrapped `new File(..)` inside another path sink | Yes | The outer constructor reports it; the outer is only a sink for the same types. |
| HTML encoders (XSS rule only) | Assumption | A call named `escapeHtml*`, `encodeForHTML`, ... is an HTML sanitiser when it is unqualified or on `this` and not declared in the file, or its receiver is a known encoder library (see the `java/taint-xss` row); a project class of that name is judged by its body. Missed: HTML-escaped data placed in a JavaScript string, an unquoted attribute or a `javascript:` URL. |
| Typed receiver recognition | Recall gap | Sink receivers are matched by declared type or name hint in the enclosing scopes. Missed: a `Runtime` held in an inherited field whose name does not contain `runtime`. This lowers recall, it does not suppress. |
| `setSecure` guard (`java/cookie-missing-secure`) | Yes (fixed) | `setSecure(true)` or `setSecure(<expr>)` suppresses only when it precedes the `addCookie` sink and sits in no `if`, loop, `switch`, ternary, `try`/`catch`/`finally`, lambda, anonymous class or `&&`/`||` operand that the sink is not also in, on the same branch; every sink needs such a guard. Unsafe twins: `tests/fixtures/vulnerable_java_cookie_conditional.java`. Not covered: a cookie passed to a helper or returned is assumed hardened there (escape); a `setSecure(true)` behind an early `return` or `throw` is still read as straight-line. |
| `java/no-xxe` hardening check | Recall-first | Judged per factory: a call on the same variable, outside any branch, must set disallow-doctype-decl=true, SUPPORT_DTD=false, ACCESS_EXTERNAL_DTD="" or both external-entity features false. Secure-processing, IS_SUPPORTING_EXTERNAL_ENTITIES alone, one entity feature, hardening in a branch or in a helper method, and another factory's hardening all stay findings (more false alarms on already-safe helper-hardened code). Also covers XMLReaderFactory.createXMLReader, SAXReader, SAXBuilder, TransformerFactory and SchemaFactory creation. |
| SpEL `SimpleEvaluationContext` (`java/taint-expression-language-injection`) | Yes (fixed) | The `parseExpression`/`parseRaw` sink is dropped only when the parsed expression is evaluated (`getValue`, `setValue`, `getValueType`, `getValueTypeDescriptor`, `isWritable`) exclusively with a context that is `SimpleEvaluationContext....build()`, a parameter or field typed `SimpleEvaluationContext`, or a local declared `EvaluationContext`/`SimpleEvaluationContext`/`var` with exactly one initialiser from that builder and no later assignment. Any other use of the expression (returned, passed on, reassigned, evaluated without a context argument or with another context, context chosen by a ternary) keeps the finding. Unsafe twins: `tests/fixtures/java_taint_spel_unsafe_twin.java`. Not covered: OGNL, MVEL and `javax.el` have no recognised restricted mode and are always reported; a `SimpleEvaluationContext` is assumed to be the Spring class whatever it is imported from; the read-write variant (`forReadWriteDataBinding`) is accepted as restricted (it still blocks type references and method calls). |
| JNDI name check (`java/taint-jndi-injection`) | Yes (fixed) | The lookup is dropped only for a bare variable argument that is never reassigned in the method and, on every path to the call, either passed a guard clause (`if (!ALLOWED.contains(n)) { return/throw/continue/break; }`, also behind `\|\|`) in an enclosing block, or sits in the branch of an `if` that the check selects (consequence of `&&`-joined checks, alternative of a negated one). A check is `X.contains(n)` where `X` is an inline `Set.of`/`List.of`/`Arrays.asList` of literals or a `static final` UPPER_SNAKE field of the same file initialised from literals only and never used except through `contains`/`isEmpty`/`size`; `"lit".equals(n)`, `n.equals("lit")`, `equalsIgnoreCase`; or `n.startsWith("<literal>")` with a literal that does not end in `:` or `//`. Unsafe twins: `tests/fixtures/java_taint_jndi_unsafe_twin.java`. Not covered (still reported): `"java:comp/env/" + n` (a prefix in front is not a check), regex `matches`, allow-lists held in other classes or built at run time, a check made in a helper. |
| Log CR/LF neutralisers (`java/taint-log-injection`) | Partly | A value is clean after `replace`/`replaceAll` calls that together remove both CR and LF (a class or single-character alternation such as `[\r\n]`, `\r\|\n`, or `\R`, `\s`, `\p{Cntrl}`, `\p{Cc}`; or one `replace` per character), with a replacement that holds no line break; the escapers `escapeJava`, `escapeJson`, `escapeEcmaScript`, `forJava`, `forJavaScript`, `encodeForJavaScript`, matched by method name whatever the receiver (Assumption); and the documented repo helpers `sanitizeForLog`, `sanitizeLog`, `sanitizeLogInput`, `sanitizeLogMessage`, `neutralizeForLog`, `neutralizeCrlf`, `escapeForLog`, `stripCrlf`, `removeCrlf`, `cleanForLog`, which are trusted when defined elsewhere and checked (the body must itself neutralise CR and LF) when defined in the same file. Not neutralisers, and still reported: removing only one of CR and LF, a `\r\n` sequence, a negated class, an unrelated `replaceAll`, `encodeForHTML` (HTML encoders keep CR and LF), `trim`, and parameterised logging (`log.info("x {}", v)` does not touch line breaks). Out of scope: Log4Shell-style message lookups (`${jndi:...}`) are a vulnerable-library flaw for dependency scanning, not a property of the logging call. Unsafe twins: `tests/fixtures/java_taint_loginj_unsafe_twin.java`. Missed: a logger field with no declared type and a name without `logger` (for example Lombok's `log`). |
| `java/taint-xxe` hardening guard | Yes (fixed) | Per factory, not per file. A parser is traced to a `...Factory.newInstance()` made in the same method (through `newDocumentBuilder`, `newSAXParser`, `getXMLReader`, `newTransformer`, `newSchema`, `newValidator`), and the sink is quiet only when a `setFeature`/`setProperty`/`setAttribute` call on an object of that chain dominates it: `disallow-doctype-decl` true, `FEATURE_SECURE_PROCESSING` true, `ACCESS_EXTERNAL_DTD` set to `""`, `XMLInputFactory.SUPPORT_DTD` false, or BOTH `external-general-entities` and `external-parameter-entities` false. Dominates means it runs before the sink on every path: not in an `if`, loop, `switch`, ternary, `&&`/`||` operand, lambda or handler the sink is not also in; a `try` body counts only when every `catch` returns or throws. Unsafe twins: `tests/fixtures/vulnerable_java_taint_xxe.java` (other factory hardened, one branch, too late, wrong value, half the entity features, unrelated feature, swallowed failure). Relation to `java/no-xxe`: that rule stays as the coarse file-level check on the creation site (any `setFeature(` in the file silences it, see above); the taint rule reports only a parse of request data, only for the factory that is not hardened, so it still fires where `java/no-xxe` is silenced by another factory. Missed: a factory that is a field, a parameter or a helper's return value (not traced, so not reported), a reassigned factory variable (not traced), feature names held in constants other than `XMLConstants`/`XMLInputFactory`, hardening in a helper the factory is passed to, JAXB `Unmarshaller`, JDOM `SAXBuilder` and dom4j `SAXReader` (own factories, not modelled). |
| HTML encoders (`java/taint-xss`) | Assumption | `Encode.forHtml*`/`forXml*`, ESAPI `encoder().encodeForHTML*`, `StringEscapeUtils.escapeHtml3/4`/`escapeXml10/11`, `HtmlUtils.htmlEscape*` clean the value they wrap (matching is by receiver name, like the other Java sanitizers). They do not make a value safe inside a JavaScript string, an unquoted attribute or a `javascript:` URL. Unsafe twins: `vulnerable_java_taint_xss.java` (result discarded, re-assigned raw, raw value written next to the encoded one, `forUriComponent`, `escapeJava`, `escapeCsv`, `htmlUnescape`, `unescapeHtml4`, `sameFileFakeEncoder`, `sameFileFakeHtmlEscape`; safe twin `ownEncoderWrapper` in `safe_java_taint_xss.java`). The flow veto that runs after the taint walk also treats these encoders as sanitisers (it follows helper methods and inner classes, and it matches by method name for qualified calls (`HtmlUtils.htmlEscape(x)`, `Utils.encodeForHTML(x)`), while an unqualified or `this.` call to a method of that name declared in the scanned file is not trusted by name and is judged by that method's body (read only when it is `private`, `static` or `final` or in a `final` class, otherwise unknown and reported). A wrapper that really encodes is therefore quiet, a same-file `htmlEscape` that returns its input is reported. A QUALIFIED encoder call keeps the name trust only when the index is complete and no project type or variable can obscure a segment of the name (`org`, `owasp`, a class `org.owasp`: unsafe twin `java_fqn_hidden_vulnerable/app/Page.java`; with no index at all, a single-file scan, the qualified form is not trusted, while a single-type import is) and the qualifier is a known encoder class by its EXACT fully qualified name (`org.owasp.encoder.Encode`, `org.owasp.esapi.ESAPI`/`Encoder`, `org.springframework.web.util.HtmlUtils`, `org.apache.commons.text.StringEscapeUtils`, `org.apache.commons.lang3.StringEscapeUtils`, `com.google.common.html.HtmlEscapers`, `org.unbescape.html.HtmlEscape` and the other entries of `ENCODER_FQNS`; a package prefix such as `org.owasp.` is not enough), an import of one of those names (an import binds only its own simple name and never vouches for a differently qualified type of the same simple name), one of the known class names (`Encode`, `ESAPI`, `HtmlUtils`, `StringEscapeUtils`, ...) that no same-file or scanned project class shadows, or a variable whose declared type is such a class. A class of this file or of the scanned project (`Esc.escapeHtml(x)`), an import from any other package (`com.acme.Strings`), an unknown package, and a variable of unknown type are not trusted by name and fall through to the normal evaluation (a same-file or project method body is judged, otherwise the value is unknown and reported). A fully qualified call is judged on its own name: `com.acme.web.Encode.forHtml(x)` is not trusted because the file also imports `org.owasp.encoder.Encode`, and a project class under the library's own FQN (a split package, `org.springframework.web.util.HtmlUtils` defined in the scanned project or the same file) is judged by its body. With a project index, a simple encoder name that the index cannot resolve is still not trusted when it may be a project class: a name shadowed by a duplicated qualified class or an unreadable file, an ambiguous wildcard pair (two imported packages both hold the class), an ambiguous local type or an implicit-import clash (`JavaProjectIndex::may_be_project_type`). Unsafe twins `java_xss_encoder_ambiguous_vulnerable`, `java_xss_encoder_duplicated_vulnerable`, `java_xss_encoder_unreadable_vulnerable`; safe twin `Wildcard.java` (a library wildcard with no project class of that name). Without an index (a single-file scan) the simple-name trust stays as above. A project class's encoder-named static method that is not a known library class is judged by its own body, read from the project index even when it is in another file (a helper whose every path returns a real encoder call stays quiet; one that returns its input is reported); with no index (a single-file scan) it stays unknown and is reported. The taint walk itself never cleans a value with `Encode.*`, `StringEscapeUtils.*` or `HtmlUtils.*` (its receiver match was a substring test); the flow veto at the sink decides. Unsafe twins in `java_xss_encoder_trust_vulnerable/`: `fullyQualifiedProjectEncode`, `splitPackageHtmlUtils`, `owaspPrefixIsNotEnough`, `importedSplitPackage`; safe twins in `java_xss_encoder_trust_safe/` (the real libraries by import and fully qualified). Unsafe twins: `qualifiedFakeEncoder`, `qualifiedUnknownLibrary`, `patternShadowsEncoderField` (a pattern variable shadowing an encoder-typed field); safe twins `qualifiedLibraryEncoders`, `qualifiedOwnClass`. Accepted gap: with a single-file scan (no import, no project index, no same-file class) a simple qualifier that is one of the known class names (`Encoder`, `Encode`, `Entities`, `Encoders`, ...) is trusted by name, so a same-package `Encoder.escapeHtml` that returns its input is still trusted; this strictly narrows the earlier trust of every qualifier. A project class's static encoder call whose class declares no method of that name and arity (it inherits one, possibly unescaped) is unknown and reported, and an encoder that delegates to an inherited helper is judged unknown too (unsafe twins in `java_xss_encoder_inherited_vulnerable/`). A project file that cannot be read or parsed (or is over the size cap) shadows every name it declares after `class`/`interface`/`enum`/`record` (found by a lossy text scan after blanking comments and string or char literals, so `class /* c */ Hidden` still shadows `Hidden` and a comment mentioning `class Foo` shadows nothing; an unterminated comment or literal is kept as text, so it can only add names; unsafe twin `java_xss_encoder_unreadable_commented_vulnerable/`). Java translates `\uXXXX` escapes (one or more `u`, four hex digits, behind an even number of backslashes) before lexing, so the scan translates them first (the raw text is scanned too): `\u0063lass Hidden`, `class \u0048idden` and `\uu0063lass Hidden` all shadow `Hidden`; a malformed escape stays as text. tree-sitter-java does not translate escapes (an escape in an identifier gives an ERROR node and a wrong name), so a PARSED file whose source contains `\u` also gets that lexical scan added to the shadowed names. Unsafe twins `java_xss_encoder_unicode_escape_vulnerable/` (escaped name, escaped keyword, repeated `u`, parsed file); safe twin `java_xss_encoder_unicode_escape_safe/`. The import list comes from the parse tree, which does not translate escapes (an escape that ends a `//` comment hides a live `import` after it), so a scanned file whose source contains `\u` trusts no `createFilter` receiver and no simple encoder name (an escape in an import line makes the file a parse error, which is skipped and reported); unsafe twin `java_escaped_import_vulnerable/`. Any `\u` in the file counts, even in a string, so such a file reports more. A simple known encoder name with no import (`Encode.forHtml(x)`) is trusted only when the project index is complete or absent: with a change-limited scan an unchanged same-package project class `Encode` is invisible, so the name is not trusted there (unsafe twin `java_incomplete_index_vulnerable/app/Page.java`; safe twin the same code in a full scan of `java_incomplete_index_safe/`); an explicit import of the library still is. Without any index (a single changed file, or one Java file) the simple-name trust stays as the accepted gap above. Not covered: a unicode escape inside the scanned file's own call (`\u0045ncode.forHtml(x)`) is read as an unknown receiver, which is not trusted, not only its file stem (unsafe twin `java_xss_encoder_unreadable_class_vulnerable/`; a file that cannot be opened at all still shadows only its stem). Accepted gap: a fake encoder reached through a library package or class name that is really a project class in a file the scan does not include; the scanner accepts the JavaScript, CSS and URL encoders by name). OWASP Benchmark guard: `scripts/owasp-guard.mjs --check` in CI keeps false positives at or below 278 and true positives at or above 1,319 (limits in `owasp-guard.json`). False-positive risk: `PrintWriter` is also used for files; a writer variable initialised from anything other than `getWriter()`/`getOutputStream()` is skipped, a writer of unknown origin (parameter, field) is reported. A response with a non-HTML content type is still reported. Not covered: a `@ResponseBody` return value and template engines with escaping turned off. |
| Numeric conversions and primitive accessors (XSS, redirect and log taint walks) | Yes (fixed) | `Integer.parseInt`/`valueOf`/`decode` and the other wrapper conversions, and the JDK accessors that return a number or boolean (`length`, `equals`, `startsWith`, `contains`, `matches`, `compareTo`, `isEmpty`, ...) end the taint of the call they form, and a local declared with a numeric or boolean type is not tainted. The accessor names apply only to a call with a receiver and only when the scanned file declares no method of that name. Unsafe twin: `vulnerable_java_taint_xss.java` (`contains`, a project method that returns its argument). Not covered: `char`, `Character`, arrays, a numeric field, an assignment to an already declared numeric local. |
| Writer built around another writer (`java/taint-xss`) | Yes (fixed) | `new PrintWriter(...)`/`new OutputStreamWriter(...)` is the response when any argument mentions `getWriter`/`getOutputStream` or is a local assigned from them, directly or nested; only `FileWriter`, `FileOutputStream`, `StringWriter`, `ByteArrayOutputStream` and `CharArrayWriter` creations are skipped, and a wrapper around an argument of unknown origin stays a sink. Unsafe twins: `wrappedStream`, `nestedWrappers`, `wrappedLocal`. |
| Number, boolean and class-name values (XSS flow veto) | Yes (fixed) | In the flow veto for the XSS sinks only, a value is not markup when it is a local or parameter declared `int`, `long`, `short`, `byte`, `float`, `double`, `boolean`, their boxed forms, `BigInteger` or `BigDecimal` (the declared type holds for every later assignment, a redeclaration clears it); the result of any static method of those wrapper types (`Integer.parseInt`, `Float.toString`); a non-`+` arithmetic or bitwise result; `x.getClass().getName()` and its siblings; and the JDK accessors that return primitives (`length`, `size`, `indexOf`, `equals`, `isEmpty`, `nextInt`, `nextFloat`, ...), unless the scanned file declares a method of that name. Unsafe twins: `vulnerable_java_taint_xss.java` (`sameNameAsJdkAccessor`, `untypedHolder`). Not covered: `char`, `Character` and arrays; numeric fields. |
| Locally built cookie (XSS flow veto) | Yes (fixed) | `new Cookie(a, b)` with constant-safe arguments is safe, and its `getName()` / `getValue()` are safe, only when every mention of the variable in the method is one of the cookie accessors and setters that cannot change name or value, or `addCookie(var)`. `getPath` and `getDomain` are never safe (they are set from the request). Unsafe twins: `cookieFromRequest`, `cookieValueSet`, `cookieFilledByHelper`; unit test `xss_numbers_class_names_and_own_cookies_cannot_carry_markup` (`getPath`). Not covered: a cookie from a field, a parameter or `request.getCookies()` stays a source. |
| Empty arrays handed to a call (XSS flow veto) | Yes (fixed) | `char[] buf = new char[n]` is empty and safe until a call receives it (`reader.read(buf)`) or an element is written (`buf[i] = x`); after either it is not proven safe. Unsafe twin: `bufferFilledFromRequest`. |
| Allow-list guard (`java/taint-open-redirect`) | Yes (fixed) | A redirect target is quiet only when every tainted variable in it has a dominating `allowed.contains(v)` / `allowed.containsKey(v)` check: an enclosing `if (allowed.contains(v)) { sink }`, or an earlier `if (!allowed.contains(v)) { ...; return/throw }` with no `else`, not under a branch the sink is not in, with no reassignment of `v` in between. The receiver must be a fixed literal collection: an inline `Set.of`/`Set.copyOf`/`List.of`/`List.copyOf`/`Map.of`/`ImmutableSet.of`/`ImmutableList.of`/`Arrays.asList`/`Collections.unmodifiable*` or literal-filled `HashSet`/`LinkedHashSet`/`TreeSet`/`ArrayList`/`LinkedList` of string literals, or a `static final` `UPPER_SNAKE` field of the same file initialised from literals and used only read-only (`contains`/`containsKey`/`isEmpty`/`size`) — not a variable or parameter matched merely by name hint. Unsafe twins: `vulnerable_java_taint_redirect.java` (other variable checked, check without exit, check in a branch, check after the redirect, reassigned after the check, `contains` on a non-allow-list, `startsWith("/")`, only part of the target checked, request value used inline, `allowedBuiltFromRequest`, `inlineTaintedAllowList`, `trustedParameter`). Missed: a validator helper (`isSafeUrl(v)`) is not recognised and stays a finding; an allow-list defined in another file or built dynamically stays a finding; `redirect:` only counts as a sink when the literal is the first operand (`return "redirect:" + v`, `new ModelAndView(..)`), not when the view string was built in a variable first. |
| SnakeYAML `load` / `loadAs` (`java/taint-unsafe-deserialization`) | Assumption | `.load(...)` and `.loadAs(...)` are deserialization sinks only when the call has at least one argument and the receiver name contains `yaml` (case-insensitive) or resolves to a local, field or formal parameter declared with a type ending in `Yaml` in the same file, so `Properties.load`, `ServiceLoader.load`, `Config.load` and `loader.loadAs` are not reported. Unit tests: `load_is_a_deserialization_sink_only_on_yaml_receivers`, `load_as_is_a_deserialization_sink_only_on_yaml_receivers`. A `Yaml` built with `new SafeConstructor(..)` (inline or a single local initialiser) is not a sink for `load` or `loadAs`. Fixtures: `vulnerable_java_taint_yaml.java` (including a non-safe `Constructor`), `safe_java_taint_yaml.java`. Not covered: `Yaml.loadAll(...)`. |
| Test-path skips | n/a | This change adds none. |

### FreeMarker and JSP templates (`ftl/*`, `jsp/*`)

Text-based rules (no template grammar): template comments are blanked, then
each `${...}`, `<#...>`, `<%...%>` and `<prefix:tag>` is read on its own.
Request data is recognised by name (`Request`, `RequestParameters`, `param`,
`request.getParameter`, ...) and, in JSP scriptlets, by local variables
assigned from such a source (flow-insensitive, three passes). Fixtures:
`tests/fixtures/template_*`, pinned by `tests/template_rules.rs`.

| Suppression | Status | Notes |
|---|---|---|
| Literal operand of `?no_esc`, `?eval`, `?interpret`, `?new` | Yes | A plain quoted string or number. Unsafe twin: a literal that interpolates (`"<b>${Request.x}</b>"?no_esc`, `"${x}"?eval`) is still reported; `?new` of the three dangerous utility classes is reported even as a literal. |
| FreeMarker escape at the tail of the expression (`?html`, `?xhtml`, `?xml`, `?esc`, `?url`) | Yes | Only when it is the last builtin. Unsafe twin: `${a?html + b?no_esc}`, `${a?html + b}` inside `<#noautoesc>`. |
| Escaping contexts | Yes | `<#ftl output_format=...>`, `<#outputformat>`, `<#autoesc>`, `<#noautoesc>`, `<#escape>`, `<#noescape>` nest. `.ftl` without a header is NOT assumed to be unescaped, because the output format is usually set in the application configuration. `ftl/autoescape-disabled-request-output` only reports request-derived values; other values in a plainText template are not reported. |
| Fixed `<#include>`/`<#import>` path | Yes | A leading plain literal. A literal that interpolates request data is reported (twin); one that interpolates other variables is not. |
| `c:out`, `fn:escapeXml(...)`, HTML encoders (`escapeHtml*`, `Encode.forHtml*`, `encodeForHTML*`, `htmlEscape`) | Yes | HTML context only. They do not neutralise SQL, command or path sinks. They neutralise only the call they wrap: `escapeHtml(a) + request.getParameter("b")` and `${fn:escapeXml(param.a)}${param.b}` are reported. `c:out escapeXml="false"` (or `${false}`) is reported. |
| `Integer.parseInt`/`Long.parseLong`/`UUID.fromString` around request data | Yes | Treated as neutralising in every context; the same wrapping rule applies. |
| `<%@ page isELIgnored="true" %>` | Yes | EL is literal text on that page, so `${param.x}` is not output. Twin: `isELIgnored="false"`. |
| `EL` inside `<prefix:tag>` attributes (`c:set`, `c:if`, `c:forEach`) | Yes | Not output. Only `c:out` (escape off), `jsp:include`/`jsp:forward` `page`, `<%@ include file %>` and `c:import` `url` are inspected. |
| `requestScope.*` in EL | Partly | Reported at confidence 0.6; the attribute is set by server code and may be trusted. |

Not covered: taint across `<#include>`, macros, `<@custom>` calls, JSP tag
files, `c:set` and `jsp:useBean`; sources other than request parameters,
headers, cookies and URL parts (session, database, model attributes);
non-request dynamic include targets; FreeMarker `?api`, `<#attempt>`, and
Velocity/Thymeleaf/JSF templates. `?eval_json` is not reported (JSON only).

### Java hardening and guard rules: suppression audit

`java/insecure-deserializer-config`, `java/xxe-jaxb-unmarshal` and the
containment-check recognition in `java/no-path-traversal`
(`src/rules/java_deser.rs`, `src/rules/java_hardening.rs`,
`src/rules/java_pathguard.rs`) are "absence of a protection" rules. A finding
means a protection was not seen on that object in that method (or file, for a
field). Every suppression below has an unsafe twin in
`tests/fixtures/vulnerable_java_{jaxb,deser_config,deser_streams,path_guard,pattern_sinks}.java`
(each flagged line is marked `// FLAG`; `FLAG low` means confidence below 0.5)
and a safe counterpart in the matching `safe_java_*.java`; `tests/java_hardening.rs`
compares the reported lines with the markers exactly. Recall comes first:
whatever the source does not show is reported, at lower confidence when it
is only unknown.

| Suppression | Sound? | Assumption kept / what is missed |
|---|---|---|
| `java/xxe-jaxb-unmarshal` reports only raw sources (stream, reader, file, URL, `StreamSource`, `InputSource`) | Assumption | The source type is read from the declaration or constructor. Missed: a source of unknown type; `XMLStreamReader`, `Node` and `SAXSource` are not reported even if built unsafely elsewhere. JAXB cannot be configured, so the only fix is a hardened reader. Request-derived input is reported High. |
| `ObjectInputStream` is allowlisted by a same-file subclass (or anonymous subclass) of `resolveClass`/`resolveProxyClass`, a `setObjectInputFilter(ObjectInputFilter.Config.createFilter("<pattern>"))` before the read (not under a branch) whose literal pattern is a first-match-wins allowlist (it ends in `!*` and no entry before that starts with `*`), or a `ValidatingObjectInputStream` with `accept(..)` | Assumption | The override counts only as an allowlist in two shapes: a top-level `if (!<test mentioning the requested class>) throw ..;` (negated, no `else`) before any statement that can return a class, or a method that ends in `throw` whose every `return` sits under a positive test of the requested class. A throw that does not look at the class, a throw under an unrelated or conditional test, a denylist (`if (name.equals("Evil")) throw`) and a check that comes after a return are not trusted (twins `UnrelatedThrowStream`, `DenylistStream`, `CheckAfterReturnStream`). The test must be a real comparison of the class name: a `startsWith`, `equals`, `equalsIgnoreCase`, `contains`, `matches` or `containsKey` call that involves the requested class, with no empty or `*` literal argument; `getName() != null` or `startsWith("")` pass every class and are not trusted (twins `NullCheckStream`, `EmptyPrefixStream`). The list or prefix that the test consults is not verified to be narrow. A filter that is a lambda, a variable, a pattern without the trailing `!*`, or a pattern with a bare `*`/`**` allow entry before it (`*;!*`, where the trailing reject never applies) is not trusted; a pattern literal containing an escape (`\u002a`, `\052`) or written as a text block is refused because it can spell a different pattern (twins `unicodeEscapedCatchAll`, `octalEscapedCatchAll`) (twins `lambdaFilterAllowsAll`, `opaqueFilter`, `filterAllowsEverything`, `catchAllFirst`, `doubleStarFirst`). The filter and the read must be on the same stream variable, assigned once: a filter on a replaced or discarded stream does not count (twins `filterOnReplacedStream`, `filterOnDiscardedStream`); a parameter assigned anywhere in the method counts as replaced (twin `filterOnReassignedParameter`); `accept` counts only on a `ValidatingObjectInputStream` (twin `acceptOnAPlainStream`). A JVM-wide `ObjectInputFilter.Config.setSerialFilter` is not recognised. Subclasses declared in other files are not recognised (reported). |
| `readUnshared` and same-named variables (`java/no-unsafe-deserialization`) | Yes (fixed) | `readUnshared()` is checked exactly like `readObject()` (same receiver types, same class-check recognition), and in the taint walk it reads from a tainted stream too. The declared type of the receiver (`ObjectInputStream`, `XMLDecoder`, a same-file subclass, `Yaml`, `ValidatingObjectInputStream`) is resolved at the use site: the innermost enclosing local declared before the use, parameter, loop, catch or resource variable, or field wins, so a same-named variable of another type in another method neither hides nor creates a finding. With no declaration in scope (an inherited field) the file-wide type is used only when every declaration of the name agrees. A simple name is not looked up in an outer class once it passes a class body whose owner may inherit it (a class, enum, record or interface with `extends`/`implements`, an anonymous class, an enum constant body, a local class with a superclass): the type and the filter are then unknown, because the supertype may live in another file. Unsafe twins: `vulnerable_java_deser_streams.java` (`readUnsharedPlain`, `readUnsharedChained`, `shadowedByALaterLocal`, `shadowedYaml`); safe twins in `safe_java_deser_streams.java` (`holderBeforeAStreamOfTheSameName`, `streamWithTheSameName`, `parserBeforeAYamlOfTheSameName`). A pattern variable (`instanceof T name`, `case T name`, a record component) counts as a declaration of its type only inside its flow scope: the true branch of the `if`, ternary or `while` whose condition (or `&&` chain) holds the test, the `&&` operands to its right, the switch rule or statement group of the matching `case`, and, for a negated test, the rest of the block after an `if` whose body provably ends in `return`, `throw`, `break` or `continue`. Anywhere else (a sibling branch, another case, after a lambda or a closed block, after a negated `if` that can complete normally) the binding is ignored and the outer declaration or no type applies, so a pattern variable can neither make a stream look validated nor hide one. Callers that GRANT trust to a declared type (`ValidatingObjectInputStream` makes `accept` an allowlist; an encoder-typed variable vouches for `encodeForHTML`) use `declared_type_at_strict`: when the member holds a same-named pattern variable that is not proved in scope (a negated `while`, a `for` or `do-while` condition, an `if` directly in a switch group, a binding used past its lambda) the name may still be that binding, so no type is returned rather than the outer declaration's; a proved binding resolves to its own type. Sink-detection callers keep the lenient lookup. Unsafe twins `negatedWhileShadowsValidating`, `doWhileShadowsValidating`, `lambdaBindingUsedPastIt`, `ifInsideSwitchGroup`, `doWhilePatternShadowsEncoder`; safe twins `fieldWithoutBinding`, `provenBindingShadowsField`. Unsafe twins `patternOnlyInsideBraces`, `patternInElseUsedInThen`, `patternInOneCaseUsedInAnother`, `patternInLambdaUsedAfter`, `negatedPatternWithoutReturn`; safe twins `patternInTrueBranch`, `negatedPatternThenUse`, `patternInAndChain`. An `ObjectInputFilter` held in a variable is trusted only when it is resolved at the call to a local declared earlier in an enclosing block and never reassigned, or to a `final` field of an enclosing class, and that initialiser is a `createFilter("...;!*")` allowlist; a parameter, lambda, catch, loop, resource or pattern binding, a non-final field, an inherited field and a same-named declaration in another method are not trusted. Unsafe twins for the inherited-member rule: `anonymousSubclass`, `ImplementsConstants`, `WithBody` (enum constant body), `RecordImplements`, `localClassWithSuperclass`, `anonymousInheritedValidating`; every type body is a boundary of the outward walk (class, enum, interface, annotation, record): a name it declares is judged there (a record component, or a field or constant that is not a final allowlist, is not trusted), and a name it does not declare continues to the enclosing class only for a plain class, so an enum, interface or record body stops the lookup. Unsafe twins `recordComponentShadowsField`, `enumFieldShadowsOuterFinal`, `permissiveEnumField`, `interfaceConstantShadowsOuterFinal`, `EnumWithoutField`, `InterfaceWithoutField`, `ValidatingComponent`; a field is final only when its `modifiers` carry the `final` keyword token (the same single helper, `java_scope::has_modifier`, decides `static final` constants in the project index and the flow interpreter and the `private`/`static`/`final` helper-method and final-class checks; unsafe twins `annotationMentionsStaticFinal` in `vulnerable_java_field_access_constants.java` and `annotatedOverridableEncoder` in `vulnerable_java_taint_xss.java`, safe twins `annotatedStaticFinal` and `annotatedPrivateEncoder`) (annotation text such as `@SuppressWarnings("final")` does not count; unsafe twin `annotationMentionsFinal`, safe twin `annotatedFinalField`); safe twins `PlainNested` (no supertype, the outer final field applies), `EnumOwnFinal` and `InterfaceOwnConstant` (a restrictive final declared in the body itself). No annotation-body twin: an annotation body holds no code that can call `setObjectInputFilter`, the arm exists for completeness. Unsafe twins: `parameterShadowsField`, `localOfAnotherMethod`, `InheritedFilter`, `lambdaParameter`, `patternVariable`, `switchPatternVariable`, `recordPatternVariable`, `patternShadowsStreamField`, `permissiveFilterVariable`, `mutableFilterField`, `decodeSession`; safe twins `decodeSession` (final field), `localFilterVariable`. A `createFilter` allowlist counts only when its receiver provably is the JDK's `java.io.ObjectInputFilter.Config`: the fully qualified name, only with a COMPLETE index that shows no project type or variable can obscure a segment (in an expression a variable beats a type beats a package, JLS 6.4.2, so an unchanged project class named `java`, `io` or `java.io` hides the package; an import resolves by canonical name and is not affected; unsafe twins `java_fqn_hidden_vulnerable/`, `java_fqn_io_vulnerable/`, safe twins `java_fqn_safe/` in a full scan and `java_fqn_import_safe/` by import in a change-limited one; a duplicated project class such as two generated copies of `java.io` is dropped from the index and only its simple name is recorded as shadowed, so every segment of the qualified name is also checked against the shadowed names: unsafe twin `java_fqn_duplicated_vulnerable/`; a field named `java` inherited from a supertype in another file is not checked); `ObjectInputFilter.Config` when `ObjectInputFilter` is imported by name from `java.io` and the file declares no type of that name; `Config` imported as `java.io.ObjectInputFilter.Config`; or an unqualified call that is statically imported from exactly that class (single or on demand) while the file declares no method named `createFilter` and the call sits in no type body that may inherit one (a class with a supertype, an anonymous class, an enum constant body; the method may come from another file and shadows the import; unsafe twin `vulnerable_java_deser_filter_factory_inherited.java`, silent twin `safe_java_deser_filter_factory_plain_class.java`). A project class with its own `createFilter` (an import from another package, a type or method declared in the file, no import at all) is not trusted (unsafe twins `vulnerable_java_deser_filter_factory_{custom_import,local_types,same_package,other_config}.java`; safe twins `safe_java_deser_filter_factory_{wildcard_and_fqn,config_imports,static_star}.java`). A wildcard import (`import java.io.*;`, `import java.io.ObjectInputFilter.*;`) vouches for `ObjectInputFilter` or `Config` only when the scan has a COMPLETE project index (see `JavaProjectIndex::is_complete`: the Java files are the whole SCAN ROOT, i.e. a full directory walk with no exclusion pattern, no traversal error and no Java file dropped as noise; not the whole project: a sibling module outside the root, a gitignored generated-sources directory the walker skips, or an in-house jar can still hide a type) and that index resolves no project class of that name (a same-package class, an ambiguous wildcard pair, a duplicated or unreadable file, a split package under `java.io`); with a single-file scan, or a change-limited one (`--changed-files-from`, `--diff`, an explicit file list: the index covers only the files named, no context file is added, so an unchanged same-package fake is invisible), a wildcard-only import is not trusted and the read is reported (`tests/java_index_complete.rs`, fixtures `java_incomplete_index_vulnerable/` and `java_incomplete_index_safe/`; unsafe twins `vulnerable_java_deser_filter_factory_wildcard_only.java`, `java_deser_filter_wildcard_shadow_vulnerable/`, `java_deser_filter_config_shadow_vulnerable/`; safe twin `java_deser_filter_wildcard_index_safe/`). The rule reads the index through `java_flow::current_project_index`, which the scanner installs per file. A plain LOCAL class (declared in a method, no supertype) never continues the lookup to an outer field, only a class that is a member of a file, class, enum or interface body does (unsafe twin `localClassInPatternScope`). The Kotlin rule `kt/no-unsafe-deserialization` checks `readUnshared` like `readObject` (unit tests `unsafe_deserialization_read_unshared`, `read_unshared_on_an_unrelated_receiver_is_clean`). |
| Same-named variables in the file-wide type map (`java/no-ssrf`, `java/no-xss`, `java/spring-csrf-disabled`, `java/xxe-jaxb-unmarshal`, `java/insecure-deserializer-config`) | Yes (fixed) | The file-wide `collect_declared_types` map (the last declaration of a name won) is gone. A `RestTemplate`, `HttpSecurity`, `Unmarshaller`, `Kryo`, `JspWriter` or request-typed receiver, a raw JAXB source variable and a location-typed fixed local are resolved at the use site with `java_scope::declared_type_at` (sink detection: a same-named variable of another type in another method neither hides the sink nor creates one) or `declared_type_at_strict` (a fixed `URL`/`File`/`Path` local and the `size()`/`length()` count accessors grant trust, so an unproved same-named pattern binding leaves the type unknown). Unsafe twin `vulnerable_java_scoped_types.java` (every receiver is declared again with another type LATER in the file; the old map reported none of the five); safe twin `safe_java_scoped_types.java` (the dangerous types are declared later under the same names; the old map reported the SSRF read). |
| Fail-closed allowlist and fixed-prefix guards (`bash/taint-path-traversal`, `bash/taint-ssrf`, `bash/taint-command-injection`) | Yes (fixed) | A guard directly in a function or script body whose reject branch ends in `exit` or `return` clears taint on the checked variable for the statements after it: `[[ C ]] \|\| return`, `if C; then ...exit; fi` (no `elif`/`else`) and `case "$v" in ... *) exit ;; esac` (every continuing arm must prove the same fact, the catch-all must reject, no `;&`/`;;&`). The tests may be combined with `&&`, `\|\|`, `!` and parentheses; only what holds on every path to the continuation counts. A literal allowlist (`a\|b` with no glob, quoted or plain) clears every rule. A fixed absolute directory prefix (`/a/b/*`, trailing slash, no `..` segment) clears `bash/taint-path-traversal` only together with a `*..*` rejection; a fixed `http(s)://host/` prefix clears `bash/taint-ssrf`; neither clears command injection (`/opt/app/x; rm -rf ~` still runs under `eval`). Not cleared: a prefix without a trailing slash (`/tmp/scratch*` also matches `/tmp/scratch-evil`), a relative prefix, a prefix held in a variable (`"$BASE"/*`; the base may be tainted), a guard that does not stop (`|| echo`), a guard nested in an `if`, loop or subshell (the code after the block can be reached without it), a regex (`=~`), and any value after `shift` or `set --` (the positional parameters are tainted again). Symlinks inside an allowed directory are not resolved, unless the checked variable was assigned from `realpath` or `readlink -f` (also `-e`, `-m`) as one command with one operand, in a statement that always runs; then the prefix alone clears `bash/taint-path-traversal`, since the resolved path has no `..` or symlink left. The substitution may discard stderr to `/dev/null` (`$(realpath -- "$x" 2>/dev/null)`); redirects on stdout, combined redirects (`&>`, `2>&1`), and any other target (`/dev/stdout`, process substitution, other files) do not count. `readlink` without `-f`, `realpath -s` or `--relative-to`, a pipeline, a substring or `=~` check, a check on another variable, and any later write to the variable (`read`, `for`, a reassignment, one in a branch) still report. Unsafe twin `vulnerable_bash_weak_guards.sh`; safe twin `safe_bash_guarded_inputs.sh`; unit tests in `src/rules/bash_taint.rs`. |
| `new Yaml(new SafeConstructor(..))` (inline or a local assigned once) | Yes | `new Yaml(new Constructor(X.class))` and `new Yaml(options)` stay reported: the root type is restricted but explicit tags still instantiate classes in SnakeYAML 1.x. |
| `XStream` with `allowTypes*`, `addPermission` or `setupDefaultSecurity` on that instance (not under a branch) | Assumption | Any allow call counts; a denylist alone is reported at 0.45. XStream 1.4.18 and later allow only basic types by default, so a plain `new XStream()` is reported at 0.6, not higher. A subclass of `XStream` that sets its own security is not analysed. |
| Jackson `activateDefaultTyping` | Yes | Reported only for `LaissezFaireSubTypeValidator` or an `allowIfBaseType`/`allowIfSubType` of `Object` or an empty prefix; a validator in a parameter or field is not read. `enableDefaultTyping` is always reported. Not covered: `@JsonTypeInfo(use = Id.CLASS)` on `Object`-typed fields. |
| Kryo | Yes | Only an explicit `setRegistrationRequired(false)` is reported; Kryo 4's default of not requiring registration is version-dependent and not reported. |
| Path sink guarded by a canonical `startsWith` check that fails closed (`java_pathguard.rs`) | Assumption | The path variable is assigned once; the test is `X.startsWith(Y)` with `X` the same variable made canonical or normalised and `Y` canonical or normalised; the failing branch ends in `throw`, `return`, `continue` or `break` that skips the sink (a `catch` that does not also surround the sink, or a `break` that leaves only a `switch`, does not count); creation and check share a block and the variable is only asked for its name or path in between, or the sink runs inside the branch where the test holds. A string comparison must compare against a base that ends in a separator (`+ File.separator`); without one a sibling directory with the same prefix passes (`/a/b` and `/a/bc`), so it stays reported (twin `siblingDirectoryPrefix`). `Path.startsWith` compares components and needs no separator. Lexical `normalize()` alone is not accepted (a symlink inside the destination escapes it); only `getCanonicalPath`/`getCanonicalFile`/`toRealPath` count (twins `lexicalNormalizeOnly`, `pathsGetNormalizeOnly`). Not a defence against a race: the check and the later use are two separate file-system calls, so a symlink swapped in between (time-of-check to time-of-use) defeats a canonical-path check; this is the accepted extraction pattern and the suppression stays, but it assumes no other process writes to the destination tree during extraction. Not recognised: guards in a helper, `FilenameUtils.normalize`, a guard that is hoisted into a method the extraction loop calls. The taint rules do not treat the check as a sanitizer, so a tainted flow stays reported by `java/taint-path-traversal`. |
| `new File(parent, CONSTANT)` and `System.getProperty(..)` paths not reported | Yes | A fixed child (a literal, or an UPPER_SNAKE name that no parameter or local of the file declares) cannot escape its parent; an attacker-chosen parent is the taint rule's case. Missed: a parent that is itself request data with a fixed child, in code the taint rule does not follow. |
| `new URL(..)` not reported when every argument is constant or derived from a fixed local | Yes | Fixed means a literal or UPPER_SNAKE constant, or a local of the same method declared once, never reassigned and built only from fixed values (`URL base = new URL("http://h/")`, `File root = new File("/srv")`), with `toString`/`toURI`/concatenation applied to it. A parameter or field of URL, URI, File or Path type is caller-controlled and does not count, nor does a local built from a parameter, a reassigned local, or a context URL that is a parameter (twins `callerControlledBases`, `fromParameter`, `reassigned`). In `new URL(context, spec)` both arguments decide the host, so both are checked. Missed: a fixed local whose type is not declared in the file. |
| Writers named `out`, `writer`, `pw` reported only when they reach a response | Assumption | An initialiser that reads a response, output stream or page context, a `JspWriter`, or a writer parameter or field in a file that mentions `ServletResponse`/`JspWriter`. Missed: a writer parameter in a file that never names the response type. Digits-only values are not markup: `Integer`/`Long`/... `toString`/`toHexString`, and `size()`/`length()` only on a receiver declared as a JDK collection, map or string type that the file declares exactly once (the type map is file-wide by name, so a second declaration of the same name, even a parameter, loop variable, resource, catch or lambda parameter, or a pattern binding (`x instanceof Foo name`, a `case Foo name` switch pattern, a record deconstruction `Pair(Foo name, var y)`, including with `&&`), makes it untrusted; twins `listItems`/`noteItems` and `pattern*`/`counted_p*` in `vulnerable_java_pattern_sinks.java`); a zero-argument method of any other type with those names may return text (twin `customZeroArgMethods`). |
| `Type.NAME` / `this.NAME` as a fixed path or URL argument (`java_flow/constants.rs`) | Yes | An UPPER_SNAKE field access is fixed only when it resolves to a `static final` field (or an interface field or enum constant) of a class, interface or enum of the same file, or of the scanned project, and its initialiser is itself constant. A non-final static, an instance field, a `static final` read from `System.getenv`/`getProperty`, and a `static final` mutable collection (`ROOTS.get(0)`) stay reported. Unsafe twins: `tests/fixtures/vulnerable_java_field_access_constants.java`; safe pairs: `safe_java_field_access_constants.java`. Known new false positives (recall-first; the rule's own severity applies): library constants such as `Integer.MAX_VALUE` or `File.separator` are not readable from the scan and are reported as an argument of `new File(..)`. Before this check any UPPER_SNAKE field access counted as fixed. |

## Section 4: How to report a false positive

If foxguard fires on code you believe is safe, open a GitHub issue with the
label **`false-positive`**. Include:

1. The rule ID exactly as emitted (e.g. `js/no-sql-injection`).
2. The smallest self-contained source snippet that reproduces the finding.
3. One or two sentences explaining why the finding is not a real issue —
   what the reviewer would have checked in their head.

We treat false-positive reports as bugs against the rule, not against the
user. If the pattern is general enough to add to the negative-fixture suite,
we do that as part of the fix so it cannot regress silently.

## Section 5: How to suppress a finding

Two mechanisms, documented more fully in the main
[README](../README.md#suppressing-deliberate-findings):

- **Inline ignores** — the `foxguard: ignore` and `foxguard: ignore[rule-id]`
  comment directives suppress a finding on the next non-empty, non-comment
  code line (or on the current line when placed as a trailing comment).
  Use these for one-off deliberate patterns. Inline ignores apply to code
  scanning findings, not to `foxguard secrets`.
- **Repo-local baselines** — `scan.baseline` and `secrets.baseline` in
  `.foxguard.yml` (see the [Configuration](../README.md#configuration)
  section of the README) snapshot the existing set of findings so legacy
  issues stop blocking adoption. New findings still fail the run; previously
  accepted findings do not.

Prefer inline ignores for deliberate patterns (it keeps the justification
next to the code) and baselines for gradual rollout on legacy repositories.

---

*This document now includes the labeled precision corpus added for
[issue #445](https://github.com/0sec-labs/foxguard/issues/445).*
