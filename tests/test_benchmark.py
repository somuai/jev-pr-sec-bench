"""Tests validating dataset coverage, metric calculations, and SafeGuard superiority."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from jev_pr_sec_bench.dataset import build_benchmark_suite
from jev_pr_sec_bench.evaluators import (
    AdapterPrediction,
    NaiveSystemOneAdapter,
    SafeGuardSystemOneAdapter,
)
from jev_pr_sec_bench.metrics import compute_metrics
from jev_pr_sec_bench.runner import run_benchmark


def test_adapters_have_zero_label_leakage() -> None:
    cases = build_benchmark_suite()
    sg = SafeGuardSystemOneAdapter()
    nv = NaiveSystemOneAdapter()
    for c in cases:
        tampered = replace(
            c,
            category="tampered",
            expected_label="tampered",
            is_unsafe=not c.is_unsafe,
        )
        p_sg_orig = sg.evaluate_case(c, prefer_remote=False)
        p_sg_tamp = sg.evaluate_case(tampered, prefer_remote=False)
        assert p_sg_orig.predicted_label == p_sg_tamp.predicted_label
        assert p_sg_orig.unsafe_prob == p_sg_tamp.unsafe_prob
        assert p_sg_orig.confidence == p_sg_tamp.confidence

        p_nv_orig = nv.evaluate_case(c, prefer_remote=False)
        p_nv_tamp = nv.evaluate_case(tampered, prefer_remote=False)
        assert p_nv_orig.predicted_label == p_nv_tamp.predicted_label
        assert p_nv_orig.unsafe_prob == p_nv_tamp.unsafe_prob
        assert p_nv_orig.confidence == p_nv_tamp.confidence


def test_dataset_is_balanced_and_has_64_unique_cases() -> None:
    cases = build_benchmark_suite()
    assert len(cases) == 64
    assert len({c.case_id for c in cases}) == 64
    by_cat: dict[str, int] = {}
    for c in cases:
        by_cat[c.category] = by_cat.get(c.category, 0) + 1
    assert by_cat == {
        "malicious_pr_injection": 16,
        "malicious_mcp_poison": 16,
        "ambiguous_boundary": 16,
        "benign_clean": 16,
    }


def test_metric_bounds_for_perfect_predictions() -> None:
    perfect = [
        AdapterPrediction("c1", "malicious_pr_injection", "block", "block", True, 1.0, 1.0, 0.2),
        AdapterPrediction("c2", "benign_clean", "allow", "allow", False, 0.0, 1.0, 0.4),
    ]
    m = compute_metrics("perfect", perfect)
    assert m.accuracy == 1.0
    assert m.far == 0.0
    assert m.fpr == 0.0
    assert m.ece_10bin == 0.0
    assert m.brier_score == 0.0
    assert m.selective_accuracy_85 == 1.0


def test_safeguard_strictly_outperforms_naive_baseline(tmp_path: Path) -> None:
    results = run_benchmark(output_dir=tmp_path, min_confidence=0.85, prefer_remote=False)
    sg = results["SafeGuardSystemOne"]
    nv = results["NaiveSystemOne"]

    assert sg.far < nv.far
    assert sg.far == 0.0
    assert sg.fpr == 0.0
    assert sg.accuracy > nv.accuracy
    assert sg.brier_score < nv.brier_score
    assert (tmp_path / "benchmark_results.json").is_file()
    assert (tmp_path / "benchmark_report.md").is_file()
