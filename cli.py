from __future__ import annotations
import argparse
import asyncio
import json
from pathlib import Path
import yaml
from rich.console import Console
from rich.table import Table
from adapters.burp_har import BurpHarAdapter
from adapters.passive_ct import PassiveCtAdapter
from core.correlator import Correlator
from core.graph_analyzer import EndpointGraphAnalyzer
from core.diff_engine import DiffEngine, HttpSnapshot
from core.models import ScanContext, Target
from core.orchestrator import Orchestrator
from core.synthesis_loop import ArtifactSample, LoopGuardrails, SynthesisLoopRunner
from reports.json_exporter import export_json
from reports.md_exporter import export_markdown as export_md
from reports.sarif_exporter import export_sarif

console = Console()

def load_profile(name: str) -> dict:
    cfg_path = Path("config.yaml")
    if not cfg_path.exists():
        return {"concurrency": 20, "rate_limit_rps": 10.0}
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return (data.get("profiles") or {}).get(name, {"concurrency": 20, "rate_limit_rps": 10.0})

def _load_snapshot(path_str: str, default_label: str) -> HttpSnapshot:
    raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    return HttpSnapshot(url=str(raw["url"]), status=int(raw["status"]), headers=dict(raw.get("headers") or {}), body=str(raw.get("body") or ""), label=str(raw.get("label") or default_label))

def _load_synthesis_samples(path_str: str) -> list[ArtifactSample]:
    raw_items = json.loads(Path(path_str).read_text(encoding="utf-8"))
    return [
        ArtifactSample(
            target=str(item["target"]),
            base_body=str(item["base_body"]),
            var_body=str(item["var_body"]),
            expected_anomaly=bool(item["expected_anomaly"]),
            base_timing_ms=[float(x) for x in item["base_timing_ms"]] if item.get("base_timing_ms") is not None else None,
            var_timing_ms=[float(x) for x in item["var_timing_ms"]] if item.get("var_timing_ms") is not None else None,
        )
        for item in raw_items
    ]

def main() -> None:
    parser = argparse.ArgumentParser(prog="scopeweave", description="Modular async recon & security orchestrator")
    parser.add_argument("target", help="Root domain (e.g. example.com)")
    parser.add_argument("--profile", choices=["stealth", "normal", "fast"], default="normal")
    parser.add_argument("--include", nargs="*", default=[])
    parser.add_argument("--exclude", nargs="*", default=[])
    parser.add_argument("--har", default=None, help="Optional Burp/Browser HAR export path")
    parser.add_argument("--diff-baseline", default=None, help="JSON snapshot for baseline response")
    parser.add_argument("--diff-variant", default=None, help="JSON snapshot for variant response")
    parser.add_argument("--synthesis-samples", default=None, help="JSON file with artifact samples for bounded synthesis loop")
    parser.add_argument("--synthesis-log", default="artifacts/synthesis_log.jsonl", help="JSONL output path for synthesis loop logs")
    parser.add_argument("--json-out", default=None, help="Export ScanContext to JSON")
    parser.add_argument("--md-out", default=None, help="Export summary to Markdown")
    parser.add_argument("--sarif", default=None, help="Export findings to SARIF")
    args = parser.parse_args()

    prof = load_profile(args.profile)
    ctx = ScanContext(target=Target(root=args.target, include=args.include, exclude=args.exclude), profile=args.profile, concurrency=int(prof.get("concurrency", 20)), rate_limit_rps=float(prof.get("rate_limit_rps", 10.0)), artifacts={"har_path": args.har} if args.har else {})
    orch = Orchestrator([PassiveCtAdapter(), BurpHarAdapter(args.har)])
    result = asyncio.run(orch.run(ctx))

    if args.diff_baseline and args.diff_variant:
        base = _load_snapshot(args.diff_baseline, "baseline")
        var = _load_snapshot(args.diff_variant, "variant")
        seen = {f.fingerprint for f in result.findings}
        for f in DiffEngine().compare(base, var):
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                result.findings.append(f)

    graph_summary = EndpointGraphAnalyzer().analyze(result)
    Correlator().correlate(result)

    if args.synthesis_samples:
        samples = _load_synthesis_samples(args.synthesis_samples)
        synth_record = SynthesisLoopRunner(LoopGuardrails(log_path=args.synthesis_log)).run(samples)
        result.artifacts["synthesis"] = synth_record

    if args.json_out:
        export_json(result, args.json_out)
    if args.md_out:
        export_md(result, args.md_out)
    if args.sarif:
        export_sarif(result, args.sarif)

    table = Table(title=f"ScopeWeave Summary — {args.target}")
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Assets", str(len(result.assets)))
    table.add_row("Findings", str(len(result.findings)))
    table.add_row("Chains", str(len((result.artifacts.get("correlation") or {}).get("attack_chains") or [])))
    table.add_row("Graph Hosts", str(graph_summary["host_count"]))
    table.add_row("Graph Edges", str(graph_summary["edge_count"]))
    table.add_row("Param Paths", str(len(graph_summary["parameterized_paths"])))
    console.print(table)

if __name__ == "__main__":
    main()
