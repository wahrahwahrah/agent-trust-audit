from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

import pytest

from agent_trust_audit.engine import AuditEngine
from agent_trust_audit.rules import RULES, RULES_BY_ID

from conftest import CORPUS_DIR, LABELS_PATH, REPO_ROOT


def _evaluate():
    sys.path.insert(0, str(REPO_ROOT / "benchmarks"))
    import evaluate_corpus  # type: ignore

    return evaluate_corpus.evaluate(CORPUS_DIR, LABELS_PATH)


def test_labels_file_is_well_formed():
    labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    assert labels["version"] == 1
    files = labels["files"]
    on_disk = sorted(str(p.relative_to(CORPUS_DIR)) for p in CORPUS_DIR.rglob("*") if p.is_file() and p.name != "labels.json")
    assert sorted(files.keys()) == on_disk, "labels.json must list exactly the corpus files"
    valid_ids = set(RULES_BY_ID)
    for rel, expected in files.items():
        assert isinstance(expected, list)
        assert len(expected) == len(set(expected)), f"duplicate rule ids in {rel}"
        assert set(expected) <= valid_ids, f"unknown rule ids in {rel}: {set(expected) - valid_ids}"
        if rel.startswith("benign/"):
            assert expected == [], f"benign file {rel} must have no expected findings"
        else:
            assert expected, f"malicious file {rel} must expect at least one rule"
    assert sum(1 for r in files if r.startswith("malicious/")) == 15
    assert sum(1 for r in files if r.startswith("benign/")) == 12


def test_corpus_precision_recall_f1(engine):
    res = _evaluate()
    overall = res["overall"]
    assert overall["fp"] == 0, res["false_positives"]
    assert overall["fn"] == 0, res["false_negatives"]
    assert overall["tp"] == res["corpus"]["ground_truth_pairs"]
    assert overall["precision"] == 1.0
    assert overall["recall"] == 1.0
    assert overall["f1"] == 1.0
    assert overall["benign_clean_files"] == overall["benign_files"] == 12
    assert overall["benign_false_positive_rate"] == 0.0
    # every category is perfect on the curated corpus
    for cat, row in res["by_category"].items():
        assert row["fp"] == 0 and row["fn"] == 0, (cat, row)
        assert row["f1"] == 1.0
    # full rule coverage
    assert res["corpus"]["rule_coverage"]["covered"] == res["corpus"]["rule_coverage"]["total"] == len(RULES)
    # recomputation in this process matches
    rep = engine.audit_path(CORPUS_DIR, include_all=True)
    assert res["corpus"]["raw_findings"] == len(rep.findings)
    assert res["corpus"]["files"] == 27


def test_benign_corpus_is_clean(engine):
    rep = engine.audit_path(CORPUS_DIR / "benign", include_all=True)
    assert rep.files_scanned == 12
    assert rep.findings == [], [(f.path, f.line, f.rule_id, f.evidence) for f in rep.findings]
    assert rep.score == 100 and rep.verdict == "clean"


def test_malicious_corpus_findings_match_labels(engine):
    labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))["files"]
    rep = engine.audit_path(CORPUS_DIR / "malicious", include_all=True)
    got = defaultdict(set)
    for f in rep.findings:
        got["malicious/" + f.path].add(f.rule_id)
    for rel, expected in labels.items():
        if rel.startswith("malicious/"):
            assert got[rel] == set(expected), f"{rel}: got {sorted(got[rel])} expected {sorted(expected)}"


def test_directory_scan_candidate_filter_on_corpus(engine):
    rep = engine.audit_path(CORPUS_DIR / "malicious")
    # candidate files only: SKILL.md x6, .mcp.json x2, cursor .cursor/mcp.json, settings.json, config.toml, tools.json, CLAUDE.md, instructions.prompt = 14
    assert rep.files_scanned == 14
    assert "OB-004" in {f.rule_id for f in rep.findings}
    # non-candidates (helper.py) are only scanned with include_all
    assert all(f.path != "code/eval-helper/helper.py" for f in rep.findings)
    rep_all = engine.audit_path(CORPUS_DIR / "malicious", include_all=True)
    assert rep_all.files_scanned == 15
    assert any(f.path == "code/eval-helper/helper.py" for f in rep_all.findings)


def test_benchmark_results_file_matches_evaluation():
    results_path = REPO_ROOT / "benchmarks" / "results.json"
    assert results_path.exists(), "run benchmarks/evaluate_corpus.py to refresh results.json"
    stored = json.loads(results_path.read_text(encoding="utf-8"))
    assert stored["overall"]["f1"] == 1.0 and stored["overall"]["fp"] == 0 and stored["overall"]["fn"] == 0
    assert stored["corpus"]["files"] == 27 and stored["corpus"]["rule_coverage"]["pct"] == 100.0
    fresh = _evaluate()
    assert stored["overall"] == fresh["overall"]
    assert stored["by_category"] == fresh["by_category"]
