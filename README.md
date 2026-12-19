# ScopeWeave

Modular async security reconnaissance, state-diffing, and workflow orchestrator in Python (`asyncio`, `pydantic`, `aiohttp`, `rich`).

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
