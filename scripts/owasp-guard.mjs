#!/usr/bin/env node
// Foxguard precision guard on the OWASP Benchmark Java v1.2beta (all 2,740 cases). Self-contained: it needs no other
// part of the repository, only a foxguard binary and the benchmark, which is fetched at run time at a pinned commit.
//
//   node scripts/owasp-guard.mjs --foxguard <bin> [--check] [--list-fp] [--json]
//
// --check fails (exit 1) when FP rises above `fpCeiling` or TP falls below `tpFloor` in owasp-guard.json.
// The benchmark is fetched into $BENCH_COMPARE_CACHE (default: tmpdir); CI caches that folder. A scan of all 2,740 cases
// takes seconds, so the guard runs on every case and needs no subset.
//
// Scoring (the Benchmark's own rule): a case is detected when a finding sits in that case's file and is about the case's
// category, that is, its CWE tags include one of the category's CWE ids, or its rule id or title names the category.
// Per category: TPR over real cases, FPR over not-real cases. TP and FP below are the totals over all categories.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const here = dirname(fileURLToPath(import.meta.url));
export const cacheDir = process.env.BENCH_COMPARE_CACHE ?? join(tmpdir(), "0-bench-compare");

export const OWASP = {
  repo: "https://github.com/OWASP-Benchmark/BenchmarkJava",
  tag: "1.2beta",
  sha: "2734ae486356765ea4e45393a28e20bcb5047f8c",
  csv: "expectedresults-1.2beta.csv",
  csvSha256: "ae8e9386b13ec0164500f1a6fa3d0fa981495911a0f29e88a611e9a9df1b4567",
  cases: 2740,
  license: "GPL-2.0",
};

const run = (command, args, { cwd, timeoutSeconds = 900 } = {}) => {
  const p = spawnSync(command, args, { cwd, encoding: "utf8", timeout: timeoutSeconds * 1000, maxBuffer: 64 * 1024 * 1024 });
  return { status: p.status ?? 1, stdout: p.stdout ?? "", stderr: p.stderr ?? "" };
};
const git = (cwd, args) => run("git", ["-C", cwd, "-c", "user.name=guard", "-c", "user.email=guard@example.test", ...args]);

/** Fetch exactly the pinned commit, shallow, without a shell, into cache/<name>. Never overwrites; verifies the commit. */
export function pinnedClone(name, repo, sha, { log = console.log } = {}) {
  const dir = join(cacheDir, name);
  const head = () => run("git", ["-C", dir, "rev-parse", "HEAD"]);
  if (existsSync(join(dir, ".git"))) {
    const h = head();
    if (h.status === 0 && h.stdout.trim() === sha) return dir;
    throw new Error(`${dir} exists but is at ${h.stdout.trim().slice(0, 12)}, not the pinned ${sha.slice(0, 12)}; remove it to fetch again`);
  }
  mkdirSync(dir, { recursive: true });
  for (const s of [["init", "-q"], ["remote", "add", "origin", repo], ["fetch", "--depth", "1", "-q", "origin", sha], ["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"]]) {
    const r = git(dir, s);
    if (r.status !== 0) throw new Error(`git ${s[0]} for ${name} failed: ${r.stderr.trim().slice(-300)}`);
  }
  if (head().stdout.trim() !== sha) throw new Error(`${name}: fetched commit is not ${sha}`);
  log(`fetched ${name} at ${sha.slice(0, 12)}`);
  return dir;
}

export function owaspDir() { return pinnedClone("BenchmarkJava", OWASP.repo, OWASP.sha); }

/** Rows of expectedresults-*.csv: "BenchmarkTest00001,pathtraver,true,22". Comment and header lines are skipped. */
export function parseExpectedResults(csv) {
  return csv.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => l.split(",")).filter((p) => p.length >= 3 && /^BenchmarkTest\d+$/.test(p[0])).map((p) => ({ name: p[0], category: p[1], real: p[2] === "true", cwe: p[3] }));
}

export function owaspCases() {
  const raw = readFileSync(join(owaspDir(), OWASP.csv));
  const sha = createHash("sha256").update(raw).digest("hex");
  if (sha !== OWASP.csvSha256) throw new Error(`${OWASP.csv} does not match the pinned SHA-256 ${OWASP.csvSha256}`);
  const rows = parseExpectedResults(raw.toString("utf8"));
  if (rows.length !== OWASP.cases) throw new Error(`expected ${OWASP.cases} cases, parsed ${rows.length}`);
  return rows;
}

// ---- SARIF in -------------------------------------------------------------------------------------------------------
const cweNumbers = (text) => {
  const out = new Set();
  for (const m of String(text ?? "").matchAll(/cwe[-_:/ ]*0*(\d{1,4})\b/gi)) out.add(Number(m[1]));
  return out;
};

/** Words for a rule id ("java.lang.security.sqli", "SQL_INJECTION_JDBC") the category patterns can read. */
export const words = (s) => String(s ?? "").replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_./\\-]+/g, " ");

function ruleIndex(run) {
  const map = new Map();
  (run.tool?.driver?.rules ?? []).forEach((r, i) => { map.set(r.id, r); map.set(i, r); });
  for (const ext of run.tool?.extensions ?? []) for (const r of ext.rules ?? []) if (!map.has(r.id)) map.set(r.id, r);
  return map;
}

/** CWE ids a rule lists through SARIF taxonomy relationships. */
function taxaCwes(rule) {
  const out = new Set();
  for (const rel of rule?.relationships ?? []) {
    const name = rel.target?.toolComponent?.name ?? "";
    const id = String(rel.target?.id ?? "");
    if (/cwe/i.test(name) || /cwe/i.test(id)) { const n = Number(id.replace(/\D/g, "")); if (n) out.add(n); }
  }
  return out;
}

const uriPath = (uri) => {
  const raw = String(uri ?? "").replace(/^file:\/\//, "");
  try { return decodeURIComponent(raw); } catch { return raw; }
};

/** Findings { ruleId, title, category, cwe, severity, description, location } from a parsed SARIF log. */
export function fromSarif(sarif) {
  const out = [];
  for (const run of sarif.runs ?? []) {
    const rules = ruleIndex(run);
    for (const r of run.results ?? []) {
      const rule = rules.get(r.ruleId) ?? rules.get(r.ruleIndex) ?? rules.get(r.rule?.index) ?? {};
      const cwe = new Set([
        ...cweNumbers(JSON.stringify(rule.properties ?? {})), ...cweNumbers(JSON.stringify(r.properties ?? {})),
        ...cweNumbers((r.taxa ?? []).map((t) => t.id).join(" ")), ...taxaCwes(rule), ...cweNumbers(rule.helpUri),
      ]);
      const message = r.message?.text ?? r.message?.markdown ?? "";
      const title = rule.shortDescription?.text ?? rule.name ?? r.ruleId ?? message.slice(0, 80);
      const loc = r.locations?.[0]?.physicalLocation;
      const path = uriPath(loc?.artifactLocation?.uri);
      out.push({
        ruleId: r.ruleId ?? rule.id ?? "",
        title: String(title),
        category: undefined,
        cwe: [...cwe].sort((a, b) => a - b),
        severity: r.level ?? rule.defaultConfiguration?.level ?? "warning",
        description: message,
        location: path ? { path, startLine: loc?.region?.startLine ?? 1, endLine: loc?.region?.endLine ?? loc?.region?.startLine ?? 1 } : undefined,
      });
    }
  }
  return out;
}

/** Make paths relative to the scanned folder when a tool wrote absolute ones. */
export function relativeTo(findings, root) {
  const prefix = `${String(root).replace(/\/+$/, "")}/`;
  return findings.map((f) => (f.location && f.location.path.startsWith(prefix) ? { ...f, location: { ...f.location, path: f.location.path.slice(prefix.length) } } : f));
}

// ---- scoring --------------------------------------------------------------------------------------------------------
// CWE ids that count for each OWASP Benchmark category. The first is the Benchmark's own; the others are the
// neighbours scanners file the same flaw under (CWE-338 for weak random, CWE-79 children, and so on).
export const OWASP_CWES = {
  cmdi: [78, 77, 88],
  crypto: [327, 326, 780],
  hash: [328, 916, 759, 760],
  ldapi: [90],
  pathtraver: [22, 23, 36, 73],
  securecookie: [614, 1004],
  sqli: [89, 564, 943],
  trustbound: [501],
  weakrand: [330, 331, 334, 335, 338],
  xpathi: [643],
  xss: [79, 80, 83, 87],
};

/** Words that must appear in a finding's text for it to count as being about an OWASP Benchmark category. */
export const CATEGORY_WORDS = {
  cmdi: /command|os command|exec|shell|cwe-78/i,
  crypto: /crypto|cipher|encrypt|des\b|ecb|cwe-327/i,
  hash: /hash|md5|sha-?1|digest|cwe-328/i,
  ldapi: /ldap|cwe-90/i,
  pathtraver: /path|travers|directory|file access|cwe-22/i,
  securecookie: /cookie|secure flag|cwe-614/i,
  sqli: /sql|cwe-89/i,
  trustbound: /trust|session|cwe-501/i,
  weakrand: /random|prng|cwe-330/i,
  xpathi: /xpath|cwe-643/i,
  xss: /xss|cross.?site|script|cwe-79/i,
};

/** True when the finding is about the OWASP category. */
export function aboutCategory(category, finding) {
  if ((finding.cwe ?? []).some((c) => OWASP_CWES[category]?.includes(c))) return true;
  const text = `${words(finding.ruleId)} ${words(finding.title)} ${words(finding.category)}`;
  return Boolean(CATEGORY_WORDS[category]?.test(text));
}

export const caseOf = (finding) => {
  const path = finding.location?.path;
  const m = path ? /(BenchmarkTest\d{5})\.java$/.exec(basename(path)) : null;
  return m ? m[1] : undefined;
};

const ratio = (n, d) => (d ? n / d : null);

/** cases: rows { name, category, real }. findings: normalised findings. Returns { rows, total, detected }. */
export function scoreOwasp(cases, findings) {
  const byName = new Map(cases.map((c) => [c.name, c]));
  const detected = new Set();
  let otherCategory = 0, outside = 0;
  for (const f of findings) {
    const row = byName.get(caseOf(f));
    if (!row) { outside++; continue; }
    if (aboutCategory(row.category, f)) detected.add(row.name); else otherCategory++;
  }
  const rows = [...new Set(cases.map((c) => c.category))].sort().map((category) => {
    const mine = cases.filter((c) => c.category === category);
    const real = mine.filter((c) => c.real), notReal = mine.filter((c) => !c.real);
    const tp = real.filter((c) => detected.has(c.name)).length;
    const fp = notReal.filter((c) => detected.has(c.name)).length;
    return { category, real: real.length, notReal: notReal.length, tp, fp, tpr: ratio(tp, real.length), fpr: ratio(fp, notReal.length) };
  });
  const sum = (k) => rows.reduce((a, r) => a + r[k], 0);
  return { rows, total: { cases: cases.length, real: sum("real"), notReal: sum("notReal"), tp: sum("tp"), fp: sum("fp"), otherCategory, outside }, detected: [...detected].sort() };
}

// ---- the guard ------------------------------------------------------------------------------------------------------
export const limits = () => JSON.parse(readFileSync(join(here, "owasp-guard.json"), "utf8"));

export function scanOwasp(bin) {
  const folder = join(owaspDir(), "src/main/java");
  const cwd = mkdtempSync(join(tmpdir(), "owasp-guard-"));
  // The guard measures all detectors, including hygiene/java-weak-random, not the default review report.
  const p = spawnSync(bin, ["--profile", "strict", "--format", "sarif", folder], { cwd, encoding: "utf8", maxBuffer: 1 << 30 });
  if (!p.stdout) throw new Error(`foxguard produced no SARIF (exit ${p.status}): ${String(p.stderr).slice(-300)}`);
  const findings = relativeTo(fromSarif(JSON.parse(p.stdout)), folder);
  const cases = owaspCases();
  const sc = scoreOwasp(cases, findings);
  const detected = new Set(sc.detected);
  const rulesBy = new Map();
  for (const f of findings) {
    const n = caseOf(f);
    if (n) (rulesBy.get(n) ?? rulesBy.set(n, new Set()).get(n)).add(f.ruleId);
  }
  const fpCases = cases.filter((c) => !c.real && detected.has(c.name)).map((c) => ({ name: c.name, category: c.category, rules: [...(rulesBy.get(c.name) ?? [])].sort() }));
  return { tp: sc.total.tp, fp: sc.total.fp, rows: sc.rows, fpCases };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const a = process.argv.slice(2);
  const arg = (k) => (a.includes(k) ? a[a.indexOf(k) + 1] : undefined);
  const bin = arg("--foxguard");
  if (!bin) { console.error("usage: owasp-guard.mjs --foxguard <bin> [--check] [--list-fp] [--json]"); process.exit(2); }
  const r = scanOwasp(bin);
  if (a.includes("--json")) console.log(JSON.stringify({ tp: r.tp, fp: r.fp, fpCases: r.fpCases }));
  else {
    console.log(`TP ${r.tp} FP ${r.fp}`);
    for (const x of r.rows) console.log(`  ${x.category.padEnd(13)} tp ${String(x.tp).padStart(4)}/${x.real}  fp ${String(x.fp).padStart(4)}/${x.notReal}`);
    if (a.includes("--list-fp")) for (const c of r.fpCases) console.log(`${c.name} ${c.category} ${c.rules.join(",")}`);
  }
  if (a.includes("--check")) {
    const l = limits();
    const bad = [];
    if (r.fp > l.fpCeiling) bad.push(`false positives ${r.fp} > ceiling ${l.fpCeiling}`);
    if (r.tp < l.tpFloor) bad.push(`true positives ${r.tp} < floor ${l.tpFloor}`);
    if (bad.length) { console.error(`OWASP precision guard FAILED: ${bad.join("; ")}. See scripts/owasp-guard.json.`); process.exit(1); }
    console.log(`OWASP precision guard ok (FP ${r.fp} <= ${l.fpCeiling}, TP ${r.tp} >= ${l.tpFloor})`);
  }
}
