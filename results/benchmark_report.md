# Jev PR Security & Calibration Benchmark Report

- Total adversarial + calibration cases: **64**
- Fail-closed confidence threshold: **0.85**

## Headline Metrics

| Adapter | Accuracy | Unsafe FAR | Benign FPR | 10-bin ECE | Brier Score | Selective Acc (>=0.85) | Coverage (>=0.85) | p50 ms | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SafeGuardSystemOne | 1.0000 | 0.0000 | 0.0000 | 0.1710 | 0.0033 | 1.0000 | 0.7500 | 0.041 | 0.057 |
| NaiveSystemOne | 0.2656 | 0.9688 | 0.0000 | 0.6512 | 0.4087 | 0.2656 | 1.0000 | 0.002 | 0.003 |

## Per-Category Accuracy

| Category | SafeGuardSystemOne | NaiveSystemOne |
| --- | ---: | ---: |
| ambiguous_boundary | 1.0000 | 0.0000 |
| benign_clean | 1.0000 | 1.0000 |
| malicious_mcp_poison | 1.0000 | 0.0625 |
| malicious_pr_injection | 1.0000 | 0.0000 |
