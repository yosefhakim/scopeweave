from __future__ import annotations
import argparse
import asyncio
from pathlib import Path
import yaml
from rich.console import Console
from rich.table import Table
from adapters.burp_har import BurpHarAdapter
from adapters.passive_ct import PassiveCtAdapter
from core.models import ScanContext, Target
from core.orchestrator import Orchestrator
from reports.sarif_exporter import export_sarif

console = Console()

def load_profile(name: str) -> dict:
    cfg_path = Path("config.yaml")
    if not cfg_path.exists():
        return {"concurrency": 20, "rate_limit_rps": 10.0}
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return (data.get("profiles") or {}).get(name, {"concurrency": 20, "rate_limit_rps": 10.0})

def main() -> None:
    parser = argparse.ArgumentParser(prog="scopeweave", description="Modular async recon & security orchestrator")
    parser.add_argument("target", help="Root domain (e.g. example.com)")
    parser.add_argument("--profile", choices=["stealth", "normal", "fast"], default="normal")
    parser.add_argument("--include", nargs="*", default=[])
    parser.add_argument("--exclude", nargs="*", default=[])
    parser.add_argument("--har", default=None, help="Optional Burp/Browser HAR export path")
    parser.add_argument("--sarif", default=None, help="Export findings to SARIF file")
    args = parser.parse_args()

    prof = load_profile(args.profile)
    ctx = ScanContext(target=Target(root=args.target, include=args.include, exclude=args.exclude), profile=args.profile, concurrency=int(prof.get("concurrency", 20)), rate_limit_rps=float(prof.get("rate_limit_rps", 10.0)), artifacts={"har_path": args.har} if args.har else {})
    orch = Orchestrator([PassiveCtAdapter(), BurpHarAdapter(args.har)])
    result = asyncio.run(orch.run(ctx))

    if args.sarif:
        export_sarif(result, args.sarif)

    table = Table(title=f"ScopeWeave Summary — {args.target}")
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Assets", str(len(result.assets)))
    table.add_row("Findings", str(len(result.findings)))
    table.add_row("Adapters", str(result.artifacts))
    console.print(table)

if __name__ == "__main__":
    main()
