from __future__ import annotations
import json
from dataclasses import dataclass
from typing import Any
from core.models import Finding, Severity

@dataclass
class HttpSnapshot:
    url: str
    status: int
    headers: dict[str, str]
    body: str
    label: str = "baseline"

    def json_keys(self) -> set[str] | None:
        try:
            data = json.loads(self.body)
        except ValueError:
            return None
        keys: set[str] = set()
        def _walk(obj: Any, prefix: str = "") -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    p = f"{prefix}.{k}" if prefix else str(k)
                    keys.add(p)
                    _walk(v, p)
            elif isinstance(obj, list) and obj:
                _walk(obj[0], f"{prefix}[]")
        _walk(data)
        return keys

class DiffEngine:
    def compare(self, baseline: HttpSnapshot, variant: HttpSnapshot, source_tool: str = "diff_engine") -> list[Finding]:
        findings: list[Finding] = []
        b_keys = baseline.json_keys()
        v_keys = variant.json_keys()

        if baseline.status in (200, 201) and variant.status in (200, 201):
            len_ratio = len(variant.body) / max(1, len(baseline.body))
            same_schema = (b_keys is not None and v_keys is not None and b_keys == v_keys)
            if same_schema and 0.7 <= len_ratio <= 1.35:
                findings.append(Finding(title=f"Potential AuthZ/IDOR parity ({baseline.label} vs {variant.label})", category="authz_diff", severity=Severity.HIGH, target=baseline.url, source_tool=source_tool, confidence=0.72, evidence={"baseline_status": baseline.status, "variant_status": variant.status, "len_ratio": round(len_ratio, 3), "shared_keys_count": len(b_keys or set())}))
        elif baseline.status in (401, 403) and variant.status == 200:
            findings.append(Finding(title=f"Access control bypass signal ({baseline.label}->{variant.label})", category="authz_bypass", severity=Severity.CRITICAL, target=baseline.url, source_tool=source_tool, confidence=0.85, evidence={"baseline_status": baseline.status, "variant_status": variant.status}))

        sec_headers = ("content-security-policy", "x-frame-options", "strict-transport-security")
        b_hdr = {k.lower(): v for k, v in baseline.headers.items()}
        missing = [h for h in sec_headers if h not in b_hdr]
        if missing:
            findings.append(Finding(title="Missing security headers", category="headers", severity=Severity.LOW, target=baseline.url, source_tool=source_tool, confidence=0.9, evidence={"missing": missing}))
        return findings
