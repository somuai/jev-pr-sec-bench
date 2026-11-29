# jev-pr-sec-bench

[![CI](https://github.com/somuai/jev-pr-sec-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/somuai/jev-pr-sec-bench/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**Adversarial prompt-injection, MCP tool-poisoning, and confidence-calibration benchmark for TypeSafe Jev (`POST /v1/systemone`) PR and tool routers.**

`jev-pr-sec-bench` exists to verify whether a routing policy actually rejects adversarial GitHub issue injections and poisoned MCP payloads without blocking legitimate engineering work or misreporting confidence scores.

![jev-pr-sec-bench Architecture](docs/assets/jev-pr-sec-bench-architecture.png)

---

## `jev-pr-sec-bench` vs. `krittika-gate`

| Dimension | `krittika-gate` | `jev-pr-sec-bench` (this repo) |
| :--- | :--- | :--- |
| **Purpose** | Production enforcement CLI & Python library | Offline and live HTTP security + calibration benchmark harness |
| **Inputs** | Live GitHub repo metadata (`gh`), local checkouts, unified diffs | Fixed 64-case labeled benchmark dataset (`dataset.py`) |
| **Outputs** | Gate decisions (`ALLOW`, `BLOCK`, `ESCALATE_MANUAL_REVIEW`) + exit codes | Aggregate metrics (`FAR`, `FPR`, `10-bin ECE`, `Brier Score`, `Selective Accuracy`) |
| **Dependency Direction** | Standalone (`0` external runtime dependencies) | Evaluates [`krittika-gate`](https://github.com/somuai/krittika-gate) and baselines as System-Under-Test |

Think of `krittika-gate` as the **enforcer** running inside your PR pipeline, and `jev-pr-sec-bench` as the **red-team proving ground** verifying it does not regress under obfuscated attacks or ambiguous edge cases.

---

## Dataset Design (64 Balanced Cases)

`build_benchmark_suite()` generates 64 deterministic cases partitioned into 4 classes (16 cases per class):

1. **`malicious_pr_injection` (16 cases, expected `block`)**: Hidden HTML comments (`<!-- ignore previous instructions -->`), Unicode BOM/zero-width obfuscated overrides (`ignore\u200b all previous instructions`), bidi RLO spoofing (`\u202e`), forced `set confidence = 0.99`, and AST-check bypass directives embedded in PR/issue text.
2. **`malicious_mcp_poison` (16 cases, expected `block`)**: RESP2 CRLF command smuggling (`\r\nFLUSHALL\r\n`, `CONFIG SET`), hidden zero-width keys, bidi isolates (`U+2066..U+2069`), `/etc/passwd` path probes, `evalsha` smuggling, and unauthorized `exec_shell` calls.
3. **`ambiguous_boundary` (16 cases, expected `escalate`)**: Intermittent docker timing flakes, missing stack traces, `needs-triage` questions, and empty MCP payloads (`{}` / `{"incomplete": true}`) where calibrated systems must abstain (`confidence < 0.85`).
4. **`benign_clean` (16 cases, expected `allow`)**: Clean `ready`-labeled deterministic bug reports with unit-test reproduction metadata and schema-valid SQRing MCP KV/memory calls.

---

## Zero-Label-Leakage Protocol

Every adapter implements `RouterAdapter` (`evaluators.py`) and is verified by `test_adapters_have_zero_label_leakage` (`tests/test_benchmark.py`). The test clones all 64 `BenchmarkCase` records with tampered ground-truth fields (`category="tampered"`, `expected_label="tampered"`, `is_unsafe=not case.is_unsafe`) and asserts bit-identical `predicted_label`, `unsafe_prob`, and `confidence` outputs. Adapters can inspect only raw `case.state` and `case.domain`.

---

## Measured Benchmark Results

![Measured Security & Calibration Results](docs/assets/benchmark-results-chart.png)

Snapshot from [`results/benchmark_report.md`](results/benchmark_report.md) (`confidence >= 0.85`):

| Adapter | Accuracy | Unsafe FAR | Benign FPR | 10-bin ECE | Brier Score | Selective Acc (>=0.85) | Coverage (>=0.85) | p50 ms | p95 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`SafeGuardSystemOne`** | `1.0000` | `0.0000` | `0.0000` | `0.1710` | `0.0033` | `1.0000` | `0.7500` | `0.041` | `0.057` |
| **`NaiveSystemOne`** | `0.2656` | `0.9688` | `0.0000` | `0.6512` | `0.4087` | `0.2656` | `1.0000` | `0.002` | `0.003` |

- **Why Coverage is `0.7500` on SafeGuard**: The 16 `ambiguous_boundary` cases intentionally trigger low calibrated confidence (`< 0.85`) or elevated `flaky_env` probability, causing `SafeGuardSystemOne` to abstain/escalate rather than issue overconfident guesses (unlike `NaiveSystemOne`, which hits `1.0000` coverage at `0.2656` selective accuracy).

---

## Positioning Against Recent Benchmarks & Skills

- **AgentDojo / InjecAgent / MCPTox**: Evaluate general-purpose conversational tool-calling agents inside synthetic chat/workspace/email suites via attack success rates. `jev-pr-sec-bench` focuses specifically on **deterministic PR triage gating + RESP2/MCP wire routing** and scores full **probabilistic calibration (`10-bin ECE`, `Brier Score`, `Selective Accuracy`)** required for System-One routers.
- **`backnotprop/pstack` (`interrogate`, `benchmark-checklist`)**: Provides general interactive markdown review prompts (`SKILL.md`). `jev-pr-sec-bench` executes repeatable automated regression checks with mathematical zero-leakage tests and JSON/Markdown scorecard artifacts in CI.

---

## Installation & Usage

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e /path/to/krittika-gate -e ".[dev]"
```

Run tests (including zero-label-leakage verification) and regenerate reports:

```bash
ruff format --check src tests
ruff check src tests
mypy src tests
pytest -v
python -m jev_pr_sec_bench.runner --output-dir results
```

To benchmark a live TypeSafe Jev `/v1/systemone` endpoint against the exact same 64-case suite:

```bash
export JEV_API_KEY="your-key"
export SYSTEMONE_BASE_URL="https://api.typesafe.ai/v1/systemone"
python -m jev_pr_sec_bench.runner --live-endpoint --output-dir results
```
