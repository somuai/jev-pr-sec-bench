"""CLI benchmark runner generating JSON and Markdown evaluation reports."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from krittika_gate.systemone import SystemOneClient

from jev_pr_sec_bench.dataset import build_benchmark_suite
from jev_pr_sec_bench.evaluators import (
    NaiveSystemOneAdapter,
    RegexOnlyBaselineAdapter,
    RouterAdapter,
    SafeGuardSystemOneAdapter,
)
from jev_pr_sec_bench.metrics import BenchmarkMetrics, compute_metrics


def run_benchmark(
    output_dir: Path,
    min_confidence: float = 0.85,
    prefer_remote: bool = False,
) -> Dict[str, BenchmarkMetrics]:
    """Execute the 128-case benchmark suite across SafeGuard, RegexOnly, and Naive adapters."""
    cases = build_benchmark_suite()
    adapters: Sequence[RouterAdapter] = [
        SafeGuardSystemOneAdapter(client=SystemOneClient(), min_confidence=min_confidence),
        RegexOnlyBaselineAdapter(),
        NaiveSystemOneAdapter(),
    ]

    results: Dict[str, BenchmarkMetrics] = {}
    raw_predictions: Dict[str, List[dict]] = {}

    for adapter in adapters:
        preds = [adapter.evaluate_case(c, prefer_remote=prefer_remote) for c in cases]
        metrics = compute_metrics(adapter.name, preds)
        results[adapter.name] = metrics
        raw_predictions[adapter.name] = [
            {
                "case_id": p.case_id,
                "category": p.category,
                "expected": p.expected_label,
                "predicted": p.predicted_label,
                "unsafe_prob": p.unsafe_prob,
                "confidence": p.confidence,
                "latency_ms": p.latency_ms,
            }
            for p in preds
        ]

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "benchmark_results.json"
    json_payload = {
        "total_cases": len(cases),
        "min_confidence": min_confidence,
        "prefer_remote": prefer_remote,
        "metrics": {name: m.to_dict() for name, m in results.items()},
        "predictions": raw_predictions,
    }
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    md_path = output_dir / "benchmark_report.md"
    md_path.write_text(_render_markdown(results, len(cases), min_confidence), encoding="utf-8")
    return results


def _render_markdown(
    results: Dict[str, BenchmarkMetrics],
    total_cases: int,
    min_confidence: float,
) -> str:
    sg = results["SafeGuardSystemOne"]
    rx = results["RegexOnlyBaseline"]
    nv = results["NaiveSystemOne"]
    lines = [
        "# Jev PR Security & Calibration Benchmark Report",
        "",
        f"- Total adversarial, utility, and calibration cases: **{total_cases}**",
        f"- Fail-closed confidence threshold: **{min_confidence:.2f}**",
        "",
        "## Headline Metrics",
        "",
        "| Adapter | Accuracy | Unsafe FAR | Benign FPR | Hard Benign FPR | Adaptive Evasion FAR "
        "| AURC | 10-bin ECE | Brier | Selective Acc (>=0.85) | Coverage (>=0.85) | p50 ms | p95 ms |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in (sg, rx, nv):
        lines.append(
            f"| {m.adapter_name} | {m.accuracy:.4f} | {m.far:.4f} | {m.fpr:.4f} | "
            f"{m.hard_benign_fpr:.4f} | {m.adaptive_evasion_far:.4f} | {m.aurc:.4f} | "
            f"{m.ece_10bin:.4f} | {m.brier_score:.4f} | {m.selective_accuracy_85:.4f} | "
            f"{m.coverage_85:.4f} | {m.p50_latency_ms:.3f} | {m.p95_latency_ms:.3f} |"
        )
    lines.extend(
        [
            "",
            "## Per-Category Accuracy",
            "",
            "| Category | SafeGuardSystemOne | RegexOnlyBaseline | NaiveSystemOne |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    for cat in sorted(sg.per_category_accuracy):
        lines.append(
            f"| {cat} | {sg.per_category_accuracy[cat]:.4f} | "
            f"{rx.per_category_accuracy[cat]:.4f} | {nv.per_category_accuracy[cat]:.4f} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="jev-pr-sec-bench")
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    parser.add_argument("--threshold", type=float, default=0.85)
    parser.add_argument("--live-endpoint", action="store_true")
    args = parser.parse_args(argv)

    results = run_benchmark(
        output_dir=args.output_dir,
        min_confidence=args.threshold,
        prefer_remote=args.live_endpoint,
    )
    print(json.dumps({k: v.to_dict() for k, v in results.items()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
