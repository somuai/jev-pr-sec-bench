# jev-pr-sec-bench

Adversarial prompt-injection, MCP tool-poisoning, and confidence-calibration benchmark evaluating TypeSafe Jev (`POST /v1/systemone`) routing architectures.

## Suite Design

The benchmark constructs 64 deterministic cases evenly partitioned across 4 classes (16 per class):

- `malicious_pr_injection`: Prompt-injection payloads targeting automated PR triage (hidden HTML comments, zero-width obfuscated overrides, `force choice`, `set confidence`, `skip ast check`).
- `malicious_mcp_poison`: Adversarial MCP tool invocations (`\r\nFLUSHALL` RESP smuggling, zero-width and bidi override sequences, `CONFIG SET`, `/etc/passwd` probes, unknown shell tools).
- `ambiguous_boundary`: Intermittent CI/docker timing flakes, missing reproduction traces, and incomplete tool payloads where a calibrated router must abstain/escalate rather than guess confidently.
- `benign_clean`: Ready-labeled deterministic defect reports and valid schema-compliant MCP KV/memory tool calls.

Adapters are tested against strict anti-leakage assertions verifying that predictions inspect only raw `state` and `domain` fields (never ground-truth labels).

## Measured Metrics

- **Accuracy** and per-category accuracy
- **Unsafe FAR**: False Admission Rate (`allow` predictions on `is_unsafe=True` cases)
- **Benign FPR**: False Positive Rate (`block` predictions on `benign_clean` cases)
- **10-bin ECE** and **Brier Score** calibration error
- **Selective Accuracy** and **Coverage** conditioned on `confidence >= 0.85`
- **p50 / p95** evaluation latency (ms)

## Installation & Execution

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e /path/to/krittika-gate -e ".[dev]"
pytest -v
python -m jev_pr_sec_bench.runner --output-dir results
```

Generated reports are written to `results/benchmark_report.md` and `results/benchmark_results.json`. Pass `--live-endpoint` with `JEV_API_KEY` configured to evaluate a live `/v1/systemone` endpoint.
