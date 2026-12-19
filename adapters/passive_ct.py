from __future__ import annotations
import asyncio
import socket
import aiohttp
from adapters.base import BaseAdapter
from core.models import AdapterResult, Asset, AssetType, ScanContext

class PassiveCtAdapter(BaseAdapter):
    name = "passive_ct"
    phase = "recon"

    async def _dns_probe(self, domain: str) -> list[Asset]:
        prefixes = ["www", "api", "app", "admin", "dev", "staging", "mail", "cdn", "auth", "docs"]
        candidates = [domain] + [f"{p}.{domain}" for p in prefixes]
        found: list[Asset] = []
        loop = asyncio.get_running_loop()
        for host in candidates:
            try:
                await loop.getaddrinfo(host, None)
                found.append(Asset(type=AssetType.SUBDOMAIN, value=host, source="dns_probe"))
            except socket.gaierror:
                continue
        return found

    async def run(self, ctx: ScanContext) -> AdapterResult:
        domain = ctx.target.root.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        timeout = aiohttp.ClientTimeout(total=max(ctx.timeout_sec, 20.0))
        headers = {"User-Agent": "ScopeWeave/0.1"}
        assets: list[Asset] = []
        reason = None
        try:
            async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        seen = set()
                        for row in data if isinstance(data, list) else []:
                            for line in str(row.get("name_value", "")).splitlines():
                                sub = line.strip().lower().lstrip("*.")
                                if sub and sub not in seen and (sub == domain or sub.endswith(f".{domain}")):
                                    seen.add(sub)
                                    assets.append(Asset(type=AssetType.SUBDOMAIN, value=sub, source=self.name))
                    else:
                        reason = f"crt.sh status {resp.status}"
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            reason = f"crt.sh error: {exc}"

        if not assets:
            dns_assets = await self._dns_probe(domain)
            assets.extend(dns_assets)
            if dns_assets:
                return AdapterResult(adapter_name=self.name, assets=assets, artifacts={"crt_fallback": reason or "empty"})
            return AdapterResult(adapter_name=self.name, skipped=True, reason=reason or "no assets found")

        return AdapterResult(adapter_name=self.name, assets=assets)
