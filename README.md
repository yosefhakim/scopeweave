<p align="center">
  <img src="assets/hero-3d.svg" alt="ScopeWeave v0.2.0 — Math · Physics · Graph · Passive HAR Synthesis" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/yosefhakim/scopeweave/actions"><strong>GitHub Actions CI</strong></a>
  &nbsp;·&nbsp;
  <strong>Python 3.11+</strong>
  &nbsp;·&nbsp;
  <strong>v0.2.0</strong>
  &nbsp;·&nbsp;
  <strong>15/15 Tests Passing</strong>
</p>

Modular async security reconnaissance, state-diffing, and workflow orchestrator in Python (`asyncio`, `pydantic`, `aiohttp`, `rich`) with a zero-dependency math & physics synthesis core (`scopeweave-synth`).

## Architecture

<p align="center">
  <img src="assets/architecture-3d.svg" alt="ScopeWeave 4-Layer Isometric Architecture" width="100%"/>
</p>

1. **01 HAR & Fixtures**
   - `adapters/burp_har.py`: Passive HAR extraction of `har_response_schemas`, `har_timings`, and empty query parameters.
   - `adapters/passive_ct.py`: Passive certificate transparency discovery (with DNS fallback).
   - `adapters/tool_bridge.py`: Nuclei/ffuf subprocess bridge.
   - `fixtures/synthesis_samples.json`: 10 realistic benchmark samples for passive threshold synthesis.
2. **02 Scope · Diff · Graph**
   - `core/models.py`: Unified `ScanContext`, `Asset`, `Finding`, and fingerprinting.
   - `core/scope.py`: Dynamic `include`/`exclude` wildcard scope enforcement.
   - `core/orchestrator.py`: Async bounded execution, deduplication, and graceful skips.
   - `core/diff_engine.py`: State-diffing (`baseline` vs `variant`) for auth/IDOR signals and security headers.
   - `core/correlator.py`: Host-level correlation, attack chains, and risk scoring.
3. **03 Entropy · Similarity · Jitter**
   - `core/synthesis_engine.py`: Zero-dependency math & physics layer providing `shannon_entropy`, `jaccard_similarity`, `cosine_similarity`, `normalized_edit_distance`, `signal_decay`, and `anomaly_score` (with jitter normalization and length-difference bounds).
4. **04 JSON · MD · SARIF · Synth Log**
   - `core/synthesis_loop.py`: Bounded passive synthesis loop and CLI entry point (`scopeweave-synth`).
   - `reports/`: JSON, Markdown, and SARIF 2.1.0 exporters. JSON and Markdown include `endpoint_graph`, and JSON findings automatically include a `fingerprint` field.

## Benchmark (`fixtures/synthesis_samples.json`)

The synthesis benchmark now includes **10 realistic labeled samples** (replacing the initial 2-sample smoke fixture) so that `scopeweave-synth` meaningfully differentiates across thresholds instead of tying at `1.0`:

- **5 Anomaly cases (`expected_anomaly: true`)**
  - `/me` — privilege escalation with role/token leak and strong latency delta
  - `/v1/profile` — schema expansion with PII/internal fields and moderate latency shift
  - `/v1/session` — high-entropy JWT/token payload change with latency delta
  - `/v1/auth/verify` — pure latency side-channel with identical JSON body
  - `/v1/settings` — subtle admin override & debug key addition with mild latency shift
- **5 Benign cases (`expected_anomaly: false`)**
  - `/ping` — identical body with minimal jitter
  - `/v1/catalog` — identical body with high CDN baseline jitter (tests jitter dampening)
  - `/v1/health` — timestamp/node rotation noise with moderate jitter
  - `/v1/feed` — minor benign metadata growth (`cached: true`) with noisy timing
  - `/v1/search` — borderline benign result variation and brief latency spike

## Installation

```bash
pip install -e .
```

Or install dependencies only:

```bash
pip install -r requirements.txt
```

## Quick Start

```bash
PYTHONPATH=. python3 cli.py example.com --profile stealth --json-out reports/scan.json --md-out reports/scan.md --sarif reports/scan.sarif
```

CLI synthesis options:
- `--synthesis-samples`: Path to synthesis samples JSON file.
- `--synthesis-log`: Path to write the JSONL synthesis log.

## Synthesis Loop

Run the bounded synthesis loop directly:

```bash
python3 -m core.synthesis_loop --samples fixtures/synthesis_samples.json --log artifacts/synthesis_log.jsonl
```

Or after `pip install -e .`:

```bash
scopeweave-synth --samples fixtures/synthesis_samples.json --log artifacts/synthesis_log.jsonl
```

## Tests

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```
