from __future__ import annotations
import json
from pathlib import Path
from core.models import ScanContext

def export_json(ctx: ScanContext, output_path: str = "reports/scopeweave.json") -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = ctx.model_dump(mode="json")
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out
