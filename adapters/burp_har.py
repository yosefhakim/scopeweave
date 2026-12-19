from __future__ import annotations
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from adapters.base import BaseAdapter
from core.models import AdapterResult, Asset, AssetType, Finding, ScanContext, Severity

class BurpHarAdapter(BaseAdapter):
    name = "burp_har"
    phase = "capture"

    def __init__(self, har_path: str | None = None) -> None:
        self.har_path = har_path

    async def run(self, ctx: ScanContext) -> AdapterResult:
        path_str = self.har_path or ctx.artifacts.get("har_path")
        if not path_str:
            return AdapterResult(adapter_name=self.name, skipped=True, reason="no HAR file provided")
        p = Path(str(path_str))
        if not p.exists():
            return AdapterResult(adapter_name=self.name, skipped=True, reason=f"HAR not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
        entries = ((data.get("log") or {}).get("entries") or [])
        assets: list[Asset] = []
        findings: list[Finding] = []
        for entry in entries:
            req = entry.get("request") or {}
            url = str(req.get("url") or "")
            if not url:
                continue
            parsed = urlparse(url)
            clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme and parsed.netloc else url
            assets.append(Asset(type=AssetType.URL, value=clean_url, source=self.name))
            for param in parse_qs(parsed.query).keys():
                assets.append(Asset(type=AssetType.PARAMETER, value=f"{clean_url}?{param}", source=self.name))
            headers = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (req.get("headers") or [])}
            if "authorization" in headers and parsed.scheme == "http":
                findings.append(Finding(title="Cleartext Authorization header in HAR", category="transport", severity=Severity.MEDIUM, target=clean_url, source_tool=self.name, confidence=0.8, evidence={"method": req.get("method")}))
        return AdapterResult(adapter_name=self.name, assets=assets, findings=findings)
