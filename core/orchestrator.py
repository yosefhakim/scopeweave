from __future__ import annotations
import asyncio
from typing import Iterable
from adapters.base import BaseAdapter
from core.models import ScanContext
from core.scope import ScopeManager

class Orchestrator:
    def __init__(self, adapters: Iterable[BaseAdapter]) -> None:
        self.adapters = list(adapters)

    async def run(self, ctx: ScanContext) -> ScanContext:
        scope = ScopeManager(ctx.target)
        seen_a: set[str] = set()
        dedup_assets = []
        for a in ctx.assets:
            if a.fingerprint not in seen_a:
                seen_a.add(a.fingerprint)
                dedup_assets.append(a)
        ctx.assets = dedup_assets
        seen_f: set[str] = set()
        dedup_findings = []
        for f in ctx.findings:
            if f.fingerprint not in seen_f:
                seen_f.add(f.fingerprint)
                dedup_findings.append(f)
        ctx.findings = dedup_findings
        sem = asyncio.Semaphore(max(1, ctx.concurrency))

        async def _exec(adapter: BaseAdapter) -> None:
            if not adapter.is_available():
                ctx.artifacts[f"adapter:{adapter.name}"] = {"status": "skipped", "reason": f"missing binary: {adapter.required_binary}"}
                return
            async with sem:
                res = await adapter.run(ctx)
            if res.skipped:
                ctx.artifacts[f"adapter:{adapter.name}"] = {"status": "skipped", "reason": res.reason or "skipped"}
                return
            aa = af = 0
            for asset in res.assets:
                if scope.is_in_scope(asset.value) and asset.fingerprint not in seen_a:
                    seen_a.add(asset.fingerprint)
                    ctx.assets.append(asset)
                    aa += 1
            for finding in res.findings:
                if finding.fingerprint not in seen_f:
                    seen_f.add(finding.fingerprint)
                    ctx.findings.append(finding)
                    af += 1
            ctx.artifacts.update(res.artifacts)
            ctx.artifacts[f"adapter:{adapter.name}"] = {"status": "ok", "assets_added": aa, "findings_added": af}

        results = await asyncio.gather(*(_exec(a) for a in self.adapters), return_exceptions=True)
        for adapter, outcome in zip(self.adapters, results):
            if isinstance(outcome, Exception):
                ctx.artifacts[f"adapter:{adapter.name}"] = {
                    "status": "error",
                    "error": f"{type(outcome).__name__}: {outcome}",
                }
        return ctx
