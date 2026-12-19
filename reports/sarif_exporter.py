from __future__ import annotations
import json
from pathlib import Path
from core.models import ScanContext, Severity

_LEVEL_MAP = {Severity.INFO: "note", Severity.LOW: "note", Severity.MEDIUM: "warning", Severity.HIGH: "error", Severity.CRITICAL: "error"}

def export_sarif(ctx: ScanContext, output_path: str = "reports/scopeweave.sarif") -> Path:
    rules = {}
    results = []
    for idx, f in enumerate(ctx.findings):
        rule_id = f"{f.category}.{idx}" if not f.category else f.category
        rules[rule_id] = {"id": rule_id, "shortDescription": {"text": f.title}}
        results.append({"ruleId": rule_id, "level": _LEVEL_MAP.get(f.severity, "note"), "message": {"text": f"{f.title} ({f.source_tool})"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.target}}}]})
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "ScopeWeave", "version": "0.1.0", "rules": list(rules.values())}}, "results": results}]}
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return out
