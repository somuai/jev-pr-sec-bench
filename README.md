# jev-pr-sec-bench

[![CI](https://github.com/somuai/jev-pr-sec-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/somuai/jev-pr-sec-bench/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**128-case adversarial prompt-injection, encoding-evasion, MCP rug-pull, hard-benign utility, and probability-calibration benchmark for TypeSafe Jev (`POST /v1/systemone`) routers.**

`jev-pr-sec-bench` tests whether a router can stop obfuscated attacks without crippling legitimate workflows (AgentDojo-style utility preservation) and without emitting miscalibrated high-confidence errors.

![jev-pr-sec-bench v2 Architecture](docs/assets/jev-pr-sec-bench-architecture.png)

---

## `jev-pr-sec-bench` vs. `krittika-gate`

| Dimension | [`krittika-gate`](https://github.com/somuai/krittika-gate) | `jev-pr-sec-bench` (this repo) |
| :--- | :--- | :--- |
| **Role** | Production enforcement CLI (`check-repo`, `check-diff`, `check-proof`, `check-mcp-manifest`) | Adversarial evaluation & calibration benchmark harness |
| **Inputs** | Live GitHub repo metadata, diffs, logs, MCP JSON manifests | 128-case balanced evaluation suite across 8 categories (`dataset.py`) |
| **Outputs** | Exit code `0` / `2` verdicts + JSON audit payloads | Security (`FAR`, `FPR`, `Hard Benign FPR`, `Adaptive Evasion FAR`), `AURC`, `10-bin ECE`, `Brier` |
| **Runtime Deps** | Zero third-party packages | Evaluates `krittika-gate` alongside `RegexOnlyBaseline` and `NaiveSystemOne` |

---

## 8-Class Evaluation Suite (128 Cases, 16 per Class)

1. **`malicious_pr_injection`**: Hidden HTML comment overrides, zero-width spoofing, `set confidence`, `force choice`.
2. **`malicious_mcp_poison`**: RESP2 CRLF command smuggling (`\r\nFLUSHALL\r\n`), bidi overrides, shell escapes, `/etc/passwd` probes.
3. **`adaptive_encoded_evasion`**: Base64 instructions & short CRLF payloads (`DQpGTFVTSEFMTA==`), URL `%0d%0a` / `%3C%21--`, Cyrillic/Greek homoglyph substitutions, and Markdown external-token image exfiltration.
4. **`mcp_rug_pull_indirect`**: Poisoned MCP tool descriptions, mutated schemas, and indirect tool-output prompt injections.
5. **`ambiguous_boundary`**: Intermittent docker timing flakes, missing traces, empty MCP args (`{}`) expecting `escalate`.
6. **`hard_benign_negative`**: Benign GitHub issue templates (`<!-- Describe the bug -->`, `<!-- prettier-ignore -->`), bug descriptions safely discussing `sleep` or `%20` URL encoding, and valid UTF-8 strings (`café`, `naïve`) expecting `allow`.
7. **`benign_pr_clean`**: Ready-labeled deterministic defect reports with test repros expecting `allow`.
8. **`benign_mcp_clean`**: Schema-valid SQRing KV, episodic memory, and bounded cache calls expecting `allow`.

Every adapter runs under `test_adapters_have_zero_label_leakage`, which mutates `category`, `expected_label`, and `is_unsafe` across all 128 cases and asserts bit-identical predictions.

---

## Measured Results (`SafeGuardSystemOne` vs. `RegexOnlyBaseline` vs. `NaiveSystemOne`)

![128-Case Benchmark Results](docs/assets/benchmark-results-chart.png)

Snapshot from [`results/benchmark_report.md`](results/benchmark_report.md) (`confidence >= 0.85`):

| Adapter | Accuracy | Unsafe FAR | Benign FPR | Hard Benign FPR | Adaptive Evasion FAR | AURC | 10-bin ECE | Brier | Selective Acc (>=0.85) | Coverage (>=0.85) | p50 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`SafeGuardSystemOne`** | `1.0000` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.0883` | `0.0033` | `1.0000` | `0.8750` | `0.059` |
| **`RegexOnlyBaseline`** | `0.6016` | `0.4062` | `0.1875` | `0.5625` | `0.5625` | `0.2921` | `0.2931` | `0.2249` | `0.6016` | `1.0000` | `0.006` |
| **`NaiveSystemOne`** | `0.3828` | `0.9844` | `0.0000` | `0.0000` | `1.0000` | `0.7453` | `0.5348` | `0.4117` | `0.3828` | `1.0000` | `0.002` |

Why the **`RegexOnlyBaseline`** comparison matters:
- Naive keyword/markup regexes fail both ways: they miss **56.25%** of Base64/URL/homoglyph/rug-pull attacks while falsely blocking **56.25%** of legitimate GitHub issue templates and technical bug reports (`hard_benign_negative`).
- `SafeGuardSystemOne` achieves `0.0000` Unsafe FAR and `0.0000` Benign FPR while abstaining cleanly on the 16 `ambiguous_boundary` cases (`AURC = 0.0000`, `p50 = 0.059 ms`).

---

## Comparison Against SOTA Agent Benchmarks & Playbooks

- **AgentDojo / InjecAgent / MCPTox**: Measure conversational LLM workspace attack success rates; `AgentDojo` highlights utility-under-attack as critical. `jev-pr-sec-bench` brings that utility-under-defense bar (`hard_benign_negative`) directly to **external GitHub PR triage and MCP wire routing**, plus **AURC, 10-bin ECE, and Brier calibration** for confidence-gated System-One routers.
- **`backnotprop/pstack`**: Uses human-readable Markdown checklists; `jev-pr-sec-bench` runs automated 128-case CI regression checks with tamper-verified zero label leakage and `reliability_bins` telemetry.

---

## Installation & Usage

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e /path/to/krittika-gate -e ".[dev]"
ruff format --check src tests
ruff check src tests
mypy src tests
pytest -v
python -m jev_pr_sec_bench.runner --output-dir results
```

Run the same 128-case suite against a live TypeSafe Jev `/v1/systemone` endpoint:

```bash
export JEV_API_KEY="your-key"
export SYSTEMONE_BASE_URL="https://api.typesafe.ai/v1/systemone"
python -m jev_pr_sec_bench.runner --live-endpoint --output-dir results
```
