import assert from "node:assert/strict";
import { test } from "node:test";
import { aboutCategory, caseOf, fromSarif, limits, parseExpectedResults, relativeTo, scoreOwasp } from "./owasp-guard.mjs";

const sarif = (rows) => ({ runs: [{ tool: { driver: { rules: [{ id: "java/taint-sqli", properties: { tags: ["CWE-89"] } }, { id: "java/weak-hash" }] } }, results: rows.map(([ruleId, uri, line]) => ({ ruleId, message: { text: "m" }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }] })) }] });

test("parses the expected-results CSV and skips comments", () => {
  const rows = parseExpectedResults("# test name, category, real vulnerability, cwe\nBenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,hash,false,328\n");
  assert.deepEqual(rows.map((r) => [r.name, r.category, r.real]), [["BenchmarkTest00001", "sqli", true], ["BenchmarkTest00002", "hash", false]]);
});

test("a finding counts when it is in the case file and about its category", () => {
  const cases = parseExpectedResults("BenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\nBenchmarkTest00003,hash,false,328\nBenchmarkTest00004,hash,true,328\n");
  const root = "/x/src/main/java";
  const findings = relativeTo(fromSarif(sarif([
    ["java/taint-sqli", `file://${root}/p/BenchmarkTest00001.java`, 3],
    ["java/taint-sqli", `file://${root}/p/BenchmarkTest00002.java`, 3],
    ["java/taint-sqli", `file://${root}/p/BenchmarkTest00003.java`, 3], // wrong category for a hash case
    ["java/weak-hash", `file://${root}/p/BenchmarkTest00004.java`, 3],
    ["java/weak-hash", `file://${root}/p/Other.java`, 3],
  ])), root);
  const r = scoreOwasp(cases, findings);
  assert.equal(r.total.tp, 2);
  assert.equal(r.total.fp, 1);
  assert.equal(r.total.otherCategory, 1);
  assert.equal(r.total.outside, 1);
  assert.equal(caseOf(findings[0]), "BenchmarkTest00001");
});

test("category matching reads CWE tags and rule words", () => {
  assert.equal(aboutCategory("sqli", { cwe: [89], ruleId: "x" }), true);
  assert.equal(aboutCategory("xss", { cwe: [], ruleId: "java.taint-xss" }), true);
  assert.equal(aboutCategory("sqli", { cwe: [79], ruleId: "java.taint-xss" }), false);
});

test("the recorded limits are numbers", () => {
  const l = limits();
  assert.ok(Number.isInteger(l.fpCeiling) && Number.isInteger(l.tpFloor));
});
