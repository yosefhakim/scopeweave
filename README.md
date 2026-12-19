# ScopeWeave

Modular async security reconnaissance, state-diffing, and workflow orchestrator in Python (`asyncio`, `pydantic`, `aiohttp`, `rich`).

## Architecture
- `core/models.py`: Unified `ScanContext`, `Asset`, `Finding`, and fingerprinting.
- `core/scope.py`: Dynamic `include`/`exclude` wildcard scope enforcement.
- `core/orchestrator.py`: Async bounded execution, deduplication, and graceful skips.
- `core/diff_engine.py`: State-diffing (`baseline` vs `variant`) for auth/IDOR signals and security headers.
- `core/correlator.py`: Host-level correlation, attack chains, and risk scoring.
- `core/synthesis_engine.py`: Math and physics layer providing `shannon_entropy`, `jaccard_similarity`, `cosine_similarity`, `normalized_edit_distance`, `signal_decay`, and `anomaly_score` (with jitter normalization and length-difference bounds).
- `core/synthesis_loop.py`: Bounded passive synthesis loop and CLI entry point (`scopeweave-synth`).
- `adapters/`: `passive_ct` (with DNS fallback), `burp_har` (passive HAR extraction of `har_response_schemas`, `har_timings`, and empty query parameters), and `tool_bridge` (Nuclei/ffuf subprocesses).
- `reports/`: JSON, Markdown, and SARIF 2.1.0 exporters. JSON and Markdown include `endpoint_graph`, and JSON findings automatically include a `fingerprint` field.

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

Modular async security reconnaissance, state-diffing, and workflow orchestrator in Python (`asyncio`, `pydantic`, `aiohttp`, `rich`).

## Architecture
- `core/models.py`: Unified `ScanContext`, `Asset`, `Finding`, and fingerprinting.
- `core/scope.py`: Dynamic `include`/`exclude` wildcard scope enforcement.
- `core/orchestrator.py`: Async bounded execution, deduplication, and graceful skips.
- `core/diff_engine.py`: State-diffing (`baseline` vs `variant`) for auth/IDOR signals and security headers.
- `core/correlator.py`: Host-level correlation, attack chains, and risk scoring.
- `core/synthesis_engine.py`: Math and physics layer providing `shannon_entropy`, `jaccard_similarity`, `cosine_similarity`, `normalized_edit_distance`, `signal_decay`, and `anomaly_score` (with jitter normalization and length-difference bounds).
- `core/synthesis_loop.py`: Bounded passive synthesis loop and CLI entry point (`scopeweave-synth`).
- `adapters/`: `passive_ct` (with DNS fallback), `burp_har` (passive HAR extraction of `har_response_schemas`, `har_timings`, and empty query parameters), and `tool_bridge` (Nuclei/ffuf subprocesses).
- `reports/`: JSON, Markdown, and SARIF 2.1.0 exporters. JSON and Markdown include `endpoint_graph`, and JSON findings automatically include a `fingerprint` field.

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


## Architecture
- `core/models.py`: Unified `ScanContext`, `Asset`, `Finding`, and fingerprinting.
- `core/scope.py`: Dynamic `include`/`exclude` wildcard scope enforcement.
- `core/orchestrator.py`: Async bounded execution, deduplication, and graceful skips.
- `core/diff_engine.py`: State-diffing (`baseline` vs `variant`) for auth/IDOR signals and security headers.
- `core/correlator.py`: Host-level correlation, attack chains, and risk scoring.
- `adapters/`: `passive_ct` (with DNS fallback), `burp_har`, and `tool_bridge` (Nuclei/ffuf subprocesses).
- `reports/`: JSON, Markdown, and SARIF 2.1.0 exporters.

## Quick Start
```bash
pip install -r requirements.txt
PYTHONPATH=. python3 cli.py example.com --profile stealth --json-out reports/scan.json --md-out reports/scan.md --sarif reports/scan.sarif
```
