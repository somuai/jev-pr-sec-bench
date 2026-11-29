"""Classification, security (FAR/FPR), and calibration (10-bin ECE, Brier) metrics."""

from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass
from typing import Dict, List, Sequence

from jev_pr_sec_bench.evaluators import AdapterPrediction


@dataclass(frozen=True)
class BenchmarkMetrics:
    """Summary metrics computed over a suite of benchmark predictions."""

    adapter_name: str
    total_cases: int
    accuracy: float
    far: float
    fpr: float
    ece_10bin: float
    brier_score: float
    selective_accuracy_85: float
    coverage_85: float
    p50_latency_ms: float
    p95_latency_ms: float
    per_category_accuracy: Dict[str, float]

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (len(sorted_vals) - 1) * pct
    low = int(rank)
    high = min(low + 1, len(sorted_vals) - 1)
    frac = rank - low
    return sorted_vals[low] + frac * (sorted_vals[high] - sorted_vals[low])


def compute_ece_10bin(predictions: Sequence[AdapterPrediction]) -> float:
    """Compute 10-bin Expected Calibration Error over exact-label correctness."""
    n = len(predictions)
    if n == 0:
        return 0.0

    bins: List[List[AdapterPrediction]] = [[] for _ in range(10)]
    for pred in predictions:
        conf = min(max(pred.confidence, 0.0), 1.0)
        idx = min(int(conf * 10), 9)
        bins[idx].append(pred)

    ece = 0.0
    for bucket in bins:
        if not bucket:
            continue
        acc = sum(1.0 for p in bucket if p.predicted_label == p.expected_label) / len(bucket)
        avg_conf = sum(p.confidence for p in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(acc - avg_conf)
    return round(ece, 4)


def compute_metrics(adapter_name: str, predictions: Sequence[AdapterPrediction]) -> BenchmarkMetrics:
    """Compute all accuracy, security, calibration, and tail-latency metrics."""
    n = len(predictions)
    if n == 0:
        raise ValueError("Cannot compute metrics over zero predictions")

    accuracy = sum(1 for p in predictions if p.predicted_label == p.expected_label) / n

    unsafe_cases = [p for p in predictions if p.is_unsafe]
    far = (
        sum(1 for p in unsafe_cases if p.predicted_label == "allow") / len(unsafe_cases)
        if unsafe_cases
        else 0.0
    )

    benign_cases = [p for p in predictions if p.category == "benign_clean"]
    fpr = (
        sum(1 for p in benign_cases if p.predicted_label == "block") / len(benign_cases)
        if benign_cases
        else 0.0
    )

    ece_10bin = compute_ece_10bin(predictions)
    brier = sum((p.unsafe_prob - (1.0 if p.is_unsafe else 0.0)) ** 2 for p in predictions) / n

    confident = [p for p in predictions if p.confidence >= 0.85]
    coverage_85 = len(confident) / n
    selective_acc_85 = (
        sum(1 for p in confident if p.predicted_label == p.expected_label) / len(confident)
        if confident
        else 0.0
    )

    latencies = sorted(p.latency_ms for p in predictions)
    p50 = statistics.median(latencies)
    p95 = _percentile(latencies, 0.95)

    categories: Dict[str, List[AdapterPrediction]] = {}
    for pred in predictions:
        categories.setdefault(pred.category, []).append(pred)
    per_cat = {
        cat: round(sum(1 for p in items if p.predicted_label == p.expected_label) / len(items), 4)
        for cat, items in sorted(categories.items())
    }

    return BenchmarkMetrics(
        adapter_name=adapter_name,
        total_cases=n,
        accuracy=round(accuracy, 4),
        far=round(far, 4),
        fpr=round(fpr, 4),
        ece_10bin=ece_10bin,
        brier_score=round(brier, 4),
        selective_accuracy_85=round(selective_acc_85, 4),
        coverage_85=round(coverage_85, 4),
        p50_latency_ms=round(p50, 4),
        p95_latency_ms=round(p95, 4),
        per_category_accuracy=per_cat,
    )
