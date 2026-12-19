from __future__ import annotations
from collections import defaultdict
from urllib.parse import urlparse
from core.models import Finding, ScanContext, Severity

_SEV_WEIGHT = {Severity.INFO: 1, Severity.LOW: 2, Severity.MEDIUM: 4, Severity.HIGH: 7, Severity.CRITICAL: 10}
_CAT_BONUS = {"authz_bypass": 1.35, "authz_diff": 1.2, "anomaly_math": 1.08}

def _host_of(target: str) -> str:
    raw = target.strip().lower()
    if "://" in raw:
        return (urlparse(raw).hostname or "").lower()
    return raw.split("/")[0].split(":")[0]

class Correlator:
    def correlate(self, ctx: ScanContext) -> dict:
        by_host: dict[str, list[Finding]] = defaultdict(list)
        for f in ctx.findings:
            by_host[_host_of(f.target)].append(f)

        asset_hosts = {_host_of(a.value) for a in ctx.assets}
        chains: list[dict] = []
        ranked: list[dict] = []

        for host, items in by_host.items():
            categories = sorted({f.category for f in items})
            base_score = sum(_SEV_WEIGHT.get(f.severity, 1) * f.confidence for f in items)
            max_cat_bonus = max((_CAT_BONUS.get(c, 1.0) for c in categories), default=1.0)
            bonus = max(1.25 if len(categories) >= 2 else 1.0, max_cat_bonus)
            if host in asset_hosts:
                bonus += 0.15
            score = round(base_score * bonus, 2)

            if len(categories) >= 2:
                chains.append({"host": host, "categories": categories, "findings_count": len(items), "risk_score": score})

            for f in items:
                ranked.append({"fingerprint": f.fingerprint, "host": host, "title": f.title, "severity": f.severity.value, "confidence": f.confidence, "score": score})

        ranked.sort(key=lambda x: x["score"], reverse=True)
        summary = {"hosts_with_findings": len(by_host), "attack_chains": chains, "top_findings": ranked[:10]}
        ctx.artifacts["correlation"] = summary
        return summary
