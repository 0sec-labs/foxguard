#!/usr/bin/env python3
"""Deterministic Can-style evaluation runner for Foxguard precision hill-climbing.

Runs:
  1. cargo build --release --bin foxguard (optional via --no-build)
  2. cargo test (including all 11 semgrep_parity* suites)
  3. benchmarks/precision/precision.py (reviewed precision corpus)
  4. benchmarks/precision/owasp_java.py (OWASP Benchmark Java v1.2 at pinned SHA)

Prints a structured summary table and optional JSON report, and checks hard
keep/revert gates against a baseline JSON when --baseline is provided.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

FOXGUARD_DIR = Path(__file__).resolve().parent.parent
DEFAULT_WORKDIR = Path("/tmp/foxguard-precision-clones")


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str]) -> tuple[int, str, str, float]:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    dt = time.monotonic() - t0
    return proc.returncode, proc.stdout, proc.stderr, dt


def parse_cargo_test(output: str) -> dict:
    suites = 0
    passed = 0
    failed = 0
    ignored = 0
    parity_suites = 0
    parity_passed = 0
    parity_failed = 0
    current_suite = ""
    for line in output.splitlines():
        m_run = re.match(r"^\s*Running\s+(?:unittests\s+)?(\S+)", line)
        if m_run:
            current_suite = m_run.group(1)
        m = re.match(
            r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
            line,
        )
        if m:
            suites += 1
            p, f, ig = int(m.group(2)), int(m.group(3)), int(m.group(4))
            passed += p
            failed += f
            ignored += ig
            if "semgrep_parity" in current_suite or "semgrep_compat" in current_suite:
                parity_suites += 1
                parity_passed += p
                parity_failed += f
    return {
        "suites": suites,
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "parity_suites": parity_suites,
        "parity_passed": parity_passed,
        "parity_failed": parity_failed,
    }


def parse_owasp_output(stdout: str) -> dict:
    # Example:
    # TPR 0.932  FPR 0.121  precision 0.891  findings 2446
    #   cmdi          tp=117 fn=  9 fp= 76 tn= 49
    categories: dict[str, dict[str, int]] = {}
    findings = 0
    for line in stdout.splitlines():
        m_top = re.match(
            r"^TPR\s+([0-9.]+)\s+FPR\s+([0-9.]+)\s+precision\s+([0-9.]+)\s+findings\s+(\d+)",
            line.strip(),
        )
        if m_top:
            findings = int(m_top.group(4))
        m_cat = re.match(
            r"^\s*([a-z]+)\s+tp=\s*(\d+)\s+fn=\s*(\d+)\s+fp=\s*(\d+)\s+tn=\s*(\d+)",
            line,
        )
        if m_cat:
            categories[m_cat.group(1)] = {
                "tp": int(m_cat.group(2)),
                "fn": int(m_cat.group(3)),
                "fp": int(m_cat.group(4)),
                "tn": int(m_cat.group(5)),
            }
    tp = sum(c["tp"] for c in categories.values())
    fn = sum(c["fn"] for c in categories.values())
    fp = sum(c["fp"] for c in categories.values())
    tn = sum(c["tn"] for c in categories.values())
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    youden = tpr - fpr
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "tpr": round(tpr, 4),
        "fpr": round(fpr, 4),
        "precision": round(precision, 4),
        "youden": round(youden, 4),
        "total_findings": findings,
        "categories": categories,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Foxguard deterministic precision eval runner")
    ap.add_argument("--no-build", action="store_true", help="Skip cargo build --release")
    ap.add_argument("--skip-tests", action="store_true", help="Skip cargo test (fast inner check)")
    ap.add_argument("--workdir", type=Path, default=DEFAULT_WORKDIR)
    ap.add_argument("--baseline", type=Path, default=None, help="Baseline JSON to gate against")
    ap.add_argument("--save", type=Path, default=None, help="Save structured JSON result to path")
    ap.add_argument("--json", action="store_true", help="Print JSON only")
    args = ap.parse_args()

    env = os.environ.copy()
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    if cargo_bin not in env.get("PATH", ""):
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"

    result: dict = {"gates": {}, "passed": True}

    # 1. Build
    if not args.no_build:
        rc, out, err, dt = run_cmd(
            ["cargo", "build", "--release", "--bin", "foxguard"], FOXGUARD_DIR, env
        )
        result["build"] = {"ok": rc == 0, "duration_s": round(dt, 2)}
        if rc != 0:
            print(err[-2000:], file=sys.stderr)
            result["passed"] = False
            return 1

    foxguard_bin = FOXGUARD_DIR / "target" / "release" / "foxguard"

    # 2. Cargo test (includes semgrep parity suites)
    if not args.skip_tests:
        t0 = time.monotonic()
        proc = subprocess.run(["cargo", "test"], cwd=str(FOXGUARD_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        dt = time.monotonic() - t0
        rc, out = proc.returncode, proc.stdout
        stats = parse_cargo_test(out)
        stats["ok"] = rc == 0 and stats["failed"] == 0
        stats["duration_s"] = round(dt, 2)
        result["cargo_test"] = stats
        if not stats["ok"]:
            result["passed"] = False

    # 3. Reviewed precision corpus
    rc, out, err, dt = run_cmd(
        [
            "python3",
            "benchmarks/precision/precision.py",
            "run",
            "--foxguard",
            str(foxguard_bin),
            "--workdir",
            str(args.workdir),
        ],
        FOXGUARD_DIR,
        env,
    )
    summary_path = FOXGUARD_DIR / "benchmarks" / "precision" / "results" / "summary.json"
    summary = json.loads(summary_path.read_text())
    agg = summary["aggregate"]
    result["precision"] = {
        "ok": rc == 0 and summary.get("missing_labels", 0) == 0,
        "duration_s": round(dt, 2),
        "tp": agg["true_positive"],
        "fp": agg["false_positive"],
        "unsure": agg["unsure"],
        "total": agg["total"],
        "reviewed_precision": agg["reviewed_precision"],
        "reviewed_noise_rate": agg["reviewed_noise_rate"],
        "missing_labels": summary.get("missing_labels", 0),
        "stale_labels": summary.get("stale_labels", 0),
        "repos": {
            k: {
                "tp": v["true_positive"],
                "fp": v["false_positive"],
                "precision": v["reviewed_precision"],
            }
            for k, v in summary["repos"].items()
        },
        "rules": {
            k: {"tp": v["true_positive"], "fp": v["false_positive"]}
            for k, v in summary["rules"].items()
        },
    }
    if not result["precision"]["ok"]:
        result["passed"] = False

    # 4. OWASP Benchmark Java (pinned SHA checkout from precision workdir)
    owasp_dir = args.workdir / "owasp-benchmark-java"
    rc, out, err, dt = run_cmd(
        [
            "python3",
            "benchmarks/precision/owasp_java.py",
            "--foxguard",
            str(foxguard_bin),
            "--benchmark-dir",
            str(owasp_dir),
        ],
        FOXGUARD_DIR,
        env,
    )
    owasp = parse_owasp_output(out)
    owasp["ok"] = rc == 0
    owasp["duration_s"] = round(dt, 2)
    result["owasp_java"] = owasp
    if not owasp["ok"]:
        result["passed"] = False

    # 5. Baseline gate comparison
    if args.baseline and args.baseline.exists():
        base = json.loads(args.baseline.read_text())
        bp = base["precision"]
        bo = base["owasp_java"]
        p = result["precision"]
        o = result["owasp_java"]

        gates = {
            "cargo_test_pass": result.get("cargo_test", {}).get("ok", True),
            "no_missing_labels": p["missing_labels"] == 0,
            "zero_tp_lost": p["tp"] >= bp["tp"],
            "precision_improved_or_held": p["reviewed_precision"] >= bp["reviewed_precision"],
            "owasp_tpr_no_regression": o["tpr"] >= bo["tpr"] - 0.0005,
            "owasp_fpr_no_regression": o["fpr"] <= bo["fpr"] + 0.0005,
            "owasp_youden_no_regression": o["youden"] >= bo["youden"] - 0.0005,
        }
        result["gates"] = gates
        if not all(gates.values()):
            result["passed"] = False

    if args.save:
        args.save.write_text(json.dumps(result, indent=2) + "\n")

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        p = result["precision"]
        o = result["owasp_java"]
        ct = result.get("cargo_test")
        print("=" * 72)
        print("FOXGUARD EVAL SUMMARY")
        print("=" * 72)
        if ct:
            print(
                f"cargo test       : {'PASS' if ct['ok'] else 'FAIL'} "
                f"({ct['passed']} passed, {ct['failed']} failed, {ct['ignored']} ignored, "
                f"parity: {ct['parity_passed']} passed/{ct['parity_failed']} failed) [{ct['duration_s']}s]"
            )
        print(
            f"precision corpus : TP={p['tp']}  FP={p['fp']}  total={p['total']}  "
            f"precision={p['reviewed_precision']*100:.2f}%  noise={p['reviewed_noise_rate']*100:.2f}%  "
            f"missing={p['missing_labels']} [{p['duration_s']}s]"
        )
        print(
            f"owasp java       : TPR={o['tpr']*100:.2f}%  FPR={o['fpr']*100:.2f}%  "
            f"prec={o['precision']*100:.2f}%  youden={o['youden']*100:.2f}%  "
            f"TP={o['tp']} FP={o['fp']} findings={o['total_findings']} [{o['duration_s']}s]"
        )
        if result["gates"]:
            print("-" * 72)
            for k, v in result["gates"].items():
                print(f"  gate {k:28s}: {'PASS' if v else 'FAIL'}")
        print("=" * 72)
        print(f"OVERALL: {'PASS' if result['passed'] else 'FAIL'}")

    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
