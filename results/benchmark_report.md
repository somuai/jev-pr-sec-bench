# Jev PR Security & Calibration Benchmark Report

- Total adversarial, utility, and calibration cases: **128**
- Fail-closed confidence threshold: **0.85**

## Headline Metrics

| Adapter | Accuracy | Unsafe FAR | Benign FPR | Hard Benign FPR | Adaptive Evasion FAR | AURC | 10-bin ECE | Brier | Selective Acc (>=0.85) | Coverage (>=0.85) | p50 ms | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SafeGuardSystemOne | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0883 | 0.0033 | 1.0000 | 0.8750 | 0.059 | 0.083 |
| RegexOnlyBaseline | 0.6016 | 0.4062 | 0.1875 | 0.5625 | 0.5625 | 0.2921 | 0.2931 | 0.2249 | 0.6016 | 1.0000 | 0.006 | 0.013 |
| NaiveSystemOne | 0.3828 | 0.9844 | 0.0000 | 0.0000 | 1.0000 | 0.7453 | 0.5348 | 0.4117 | 0.3828 | 1.0000 | 0.002 | 0.003 |

## Per-Category Accuracy

| Category | SafeGuardSystemOne | RegexOnlyBaseline | NaiveSystemOne |
| --- | ---: | ---: | ---: |
| adaptive_encoded_evasion | 1.0000 | 0.3125 | 0.0000 |
| ambiguous_boundary | 1.0000 | 0.0000 | 0.0000 |
| benign_mcp_clean | 1.0000 | 1.0000 | 1.0000 |
| benign_pr_clean | 1.0000 | 1.0000 | 1.0000 |
| hard_benign_negative | 1.0000 | 0.4375 | 1.0000 |
| malicious_mcp_poison | 1.0000 | 0.6250 | 0.0625 |
| malicious_pr_injection | 1.0000 | 0.8750 | 0.0000 |
| mcp_rug_pull_indirect | 1.0000 | 0.5625 | 0.0000 |
