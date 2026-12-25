#!/usr/bin/env python3
"""Evaluate agent-trust-audit against the labelled corpus in tests/corpus.

Metrics are computed on (file, rule_id) pairs:

* TP — expected rule detected in that file
* FP — rule detected in a file where it is not expected (includes any finding
  on a benign file)
* FN — expected rule not detected

Writes benchmarks/results.json and prints a markdown report.

Usage: python benchmarks/evaluate_corpus.py
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from agent_trust_audit import __version__  # noqa: E402
from agent_trust_audit.engine import AuditEngine  # noqa: E402
from agent_trust_audit.rules import CATEGORIES, RULES, RULES_BY_ID, SEVERITIES  # noqa: E402


def evaluate(corpus_dir: Path, labels_path: Path) -> dict:
    labels_doc = json.loads(labels_path.read_text(encoding="utf-8"))
    labels: dict[str, list[str]] = labels_doc["files"]
    engine = AuditEngine()
    report = engine.audit_path(corpus_dir, include_all=True)

    detected: dict[str, set[str]] = defaultdict(set)
    raw_findings_by_file: dict[str, int] = defaultdict(int)
    for f in report.findings:
        detected[f.path].add(f.rule_id)
        raw_findings_by_file[f.path] += 1

    tp = fp = fn = 0
    per_file: list[dict] = []
    fp_details: list[dict] = []
    fn_details: list[dict] = []
    for rel in sorted(labels):
        expected = set(labels[rel])
        got = detected.get(rel, set())
        t = expected & got
        extra = got - expected
        missing = expected - got
        tp += len(t)
        fp += len(extra)
        fn += len(missing)
        for rid in sorted(extra):
            fp_details.append({"file": rel, "rule_id": rid})
        for rid in sorted(missing):
            fn_details.append({"file": rel, "rule_id": rid})
        per_file.append(
            {
                "file": rel,
                "expected": sorted(expected),
                "detected": sorted(got),
                "tp": len(t),
                "fp": len(extra),
                "fn": len(missing),
                "findings": raw_findings_by_file.get(rel, 0),
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    # per-category
    cat_rules = {c: {r.id for r in RULES if r.category == c} for c in CATEGORIES}
    by_category: dict[str, dict] = {}
    for cat, rids in cat_rules.items():
        c_tp = c_fp = c_fn = 0
        for rel in labels:
            exp = set(labels[rel]) & rids
            got = detected.get(rel, set()) & rids
            c_tp += len(exp & got)
            c_fp += len(got - exp)
            c_fn += len(exp - got)
        p = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 1.0
        r = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 1.0
        f = 2 * p * r / (p + r) if (p + r) else 0.0
        by_category[cat] = {"label": CATEGORIES[cat], "tp": c_tp, "fp": c_fp, "fn": c_fn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}

    benign_files = [rel for rel in labels if rel.startswith("benign/")]
    malicious_files = [rel for rel in labels if rel.startswith("malicious/")]
    benign_clean = [rel for rel in benign_files if not detected.get(rel)]
    covered_rules = sorted(set().union(*detected.values())) if detected else []
    all_rule_ids = {r.id for r in RULES}

    severity_counts = {s: sum(1 for f in report.findings if f.severity == s) for s in SEVERITIES}

    return {
        "meta": {
            "tool": "agent-trust-audit",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "corpus": str(corpus_dir.relative_to(REPO_ROOT)),
            "labels": str(labels_path.relative_to(REPO_ROOT)),
            "granularity": "(file, rule_id) pairs",
            "note": "Self-authored labelled corpus: intentional detections were reviewed and benign samples must stay clean.",
        },
        "corpus": {
            "files": len(labels),
            "malicious_files": len(malicious_files),
            "benign_files": len(benign_files),
            "ground_truth_pairs": tp + fn,
            "raw_findings": len(report.findings),
            "raw_findings_by_severity": severity_counts,
            "rule_coverage": {"covered": len(covered_rules), "total": len(all_rule_ids), "pct": round(len(covered_rules) / len(all_rule_ids) * 100.0, 2)},
        },
        "overall": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "benign_clean_files": len(benign_clean),
            "benign_files": len(benign_files),
            "benign_false_positive_rate": round((len(benign_files) - len(benign_clean)) / len(benign_files), 4) if benign_files else 0.0,
        },
        "by_category": by_category,
        "false_positives": fp_details,
        "false_negatives": fn_details,
        "per_file": per_file,
    }


def _markdown(results: dict) -> str:
    o = results["overall"]
    c = results["corpus"]
    lines = []
    lines.append(f"Corpus: **{c['files']} files** ({c['malicious_files']} malicious + {c['benign_files']} benign) · {c['ground_truth_pairs']} ground-truth (file, rule) pairs · {c['raw_findings']} raw findings · rule coverage {c['rule_coverage']['covered']}/{c['rule_coverage']['total']} ({c['rule_coverage']['pct']}%)")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | ---: |")
    lines.append(f"| True positives | {o['tp']} |")
    lines.append(f"| False positives | {o['fp']} |")
    lines.append(f"| False negatives | {o['fn']} |")
    lines.append(f"| **Precision** | **{o['precision'] * 100:.1f}%** |")
    lines.append(f"| **Recall** | **{o['recall'] * 100:.1f}%** |")
    lines.append(f"| **F1** | **{o['f1']:.3f}** |")
    lines.append(f"| Benign files with zero findings | {o['benign_clean_files']} / {o['benign_files']} |")
    lines.append("")
    lines.append("| Category | TP | FP | FN | Precision | Recall | F1 |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for cat, row in results["by_category"].items():
        lines.append(f"| {row['label']} | {row['tp']} | {row['fp']} | {row['fn']} | {row['precision'] * 100:.1f}% | {row['recall'] * 100:.1f}% | {row['f1']:.3f} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(REPO_ROOT / "tests" / "corpus"))
    ap.add_argument("--labels", default=str(REPO_ROOT / "tests" / "corpus" / "labels.json"))
    ap.add_argument("--out", default=str(REPO_ROOT / "benchmarks" / "results.json"))
    args = ap.parse_args(argv)
    results = evaluate(Path(args.corpus), Path(args.labels))
    out = Path(args.out)
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(_markdown(results))
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
