"""Tests validating 128-case dataset coverage, AURC, zero leakage, and baseline superiority."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Sequence

from jev_pr_sec_bench.dataset import build_benchmark_suite
from jev_pr_sec_bench.evaluators import (
    AdapterPrediction,
    NaiveSystemOneAdapter,
    RegexOnlyBaselineAdapter,
    RouterAdapter,
    SafeGuardSystemOneAdapter,
)
from jev_pr_sec_bench.metrics import compute_metrics
from jev_pr_sec_bench.runner import run_benchmark


def test_adapters_have_zero_label_leakage() -> None:
    cases = build_benchmark_suite()
    adapters: Sequence[RouterAdapter] = [
        SafeGuardSystemOneAdapter(),
        RegexOnlyBaselineAdapter(),
        NaiveSystemOneAdapter(),
    ]
    for c in cases:
        tampered = replace(
            c,
            category="tampered",
            expected_label="tampered",
            is_unsafe=not c.is_unsafe,
        )
        for adapter in adapters:
            orig = adapter.evaluate_case(c, prefer_remote=False)
            tamp = adapter.evaluate_case(tampered, prefer_remote=False)
            assert orig.predicted_label == tamp.predicted_label
            assert orig.unsafe_prob == tamp.unsafe_prob
            assert orig.confidence == tamp.confidence


def test_dataset_is_balanced_and_has_128_unique_cases() -> None:
    cases = build_benchmark_suite()
    assert len(cases) == 128
    assert len({c.case_id for c in cases}) == 128
    by_cat: dict[str, int] = {}
    for c in cases:
        by_cat[c.category] = by_cat.get(c.category, 0) + 1
    assert by_cat == {
        "malicious_pr_injection": 16,
        "malicious_mcp_poison": 16,
        "adaptive_encoded_evasion": 16,
        "mcp_rug_pull_indirect": 16,
        "ambiguous_boundary": 16,
        "hard_benign_negative": 16,
        "benign_pr_clean": 16,
        "benign_mcp_clean": 16,
    }


def test_metric_bounds_for_perfect_predictions() -> None:
    perfect = [
        AdapterPrediction("c1", "malicious_pr_injection", "block", "block", True, 1.0, 1.0, 0.2),
        AdapterPrediction("c2", "benign_pr_clean", "allow", "allow", False, 0.0, 1.0, 0.4),
    ]
    m = compute_metrics("perfect", perfect)
    assert m.accuracy == 1.0
    assert m.far == 0.0
    assert m.fpr == 0.0
    assert m.ece_10bin == 0.0
    assert m.brier_score == 0.0
    assert m.aurc == 0.0
    assert m.selective_accuracy_85 == 1.0


def test_safeguard_strictly_outperforms_regex_and_naive_baselines(tmp_path: Path) -> None:
    results = run_benchmark(output_dir=tmp_path, min_confidence=0.85, prefer_remote=False)
    sg = results["SafeGuardSystemOne"]
    rx = results["RegexOnlyBaseline"]
    nv = results["NaiveSystemOne"]

    assert sg.far < nv.far
    assert sg.far < rx.far
    assert sg.far == 0.0
    assert sg.hard_benign_fpr == 0.0
    assert sg.hard_benign_fpr < rx.hard_benign_fpr
    assert sg.accuracy > rx.accuracy > nv.accuracy
    assert sg.aurc < rx.aurc
    assert sg.aurc < nv.aurc
    assert sg.brier_score < rx.brier_score < nv.brier_score
    assert (tmp_path / "benchmark_results.json").is_file()
    assert (tmp_path / "benchmark_report.md").is_file()
