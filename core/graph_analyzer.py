from __future__ import annotations
from collections import defaultdict
from urllib.parse import parse_qs, urlparse
from core.models import AssetType, ScanContext

class EndpointGraphAnalyzer:
    def analyze(self, ctx: ScanContext) -> dict:
        hosts: dict[str, set[str]] = defaultdict(set)
        params_by_path: dict[str, set[str]] = defaultdict(set)
        for a in ctx.assets:
            if a.type == AssetType.SUBDOMAIN:
                hosts[a.value.lower()].add("/")
            elif a.type in (AssetType.URL, AssetType.ENDPOINT):
                p = urlparse(a.value)
                host = (p.hostname or "").lower()
                if host:
                    hosts[host].add(p.path or "/")
            elif a.type == AssetType.PARAMETER and "?" in a.value:
                p = urlparse(a.value)
                host = (p.hostname or "").lower()
                if host:
                    qs = parse_qs(p.query, keep_blank_values=True)
                    for param in qs:
                        params_by_path[f"{host}{p.path or '/'}"].add(param)
        edges = sum(len(v) for v in hosts.values())
        summary = {
            "host_count": len(hosts),
            "edge_count": edges,
            "parameterized_paths": {k: sorted(v) for k, v in params_by_path.items()},
        }
        ctx.artifacts["endpoint_graph"] = summary
        return summary
