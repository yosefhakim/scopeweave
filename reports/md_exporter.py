from __future__ import annotations

from pathlib import Path

from core.models import ScanContext


def _endpoint_graph_section(ctx: ScanContext) -> str:
    art = getattr(ctx, "artifacts", None) or {}
    graph = art.get("endpoint_graph") if isinstance(art, dict) else None
    if not isinstance(graph, dict):
        try:
            from core.graph_analyzer import EndpointGraphAnalyzer

            graph = EndpointGraphAnalyzer().analyze(ctx)
        except Exception:
            graph = {"host_count": 0, "edge_count": 0, "parameterized_paths": {}}

    params = graph.get("parameterized_paths") or {}
    lines = [
        "## Endpoint Graph",
        f"- **Hosts:** {graph.get('host_count', 0)}",
        f"- **Edges:** {graph.get('edge_count', 0)}",
        f"- **Parameterized Paths:** {len(params)}",
    ]
    for path_key, keys in list(params.items())[:20]:
        joined_keys = ", ".join(keys) if isinstance(keys, (list, tuple, set)) else str(keys)
        lines.append(f"  - `{path_key}`: {joined_keys}")
    return "\n".join(lines)


def export_markdown(ctx: ScanContext, out_path: str | Path) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        f"# ScopeWeave Report — {ctx.target.root}",
        "",
        f"- **Profile:** `{ctx.profile}`",
        f"- **Assets:** {len(ctx.assets)}",
        f"- **Findings:** {len(ctx.findings)}",
        "",
        "## Findings",
    ]

    if not ctx.findings:
        lines.append("- No findings recorded.")
    else:
        for finding in ctx.findings:
            lines.append(f"- **[{finding.severity.value.upper()}]** {finding.title} (`{finding.target}`)")

    chains = (ctx.artifacts or {}).get("correlation", {}).get("attack_chains") or []
    lines.extend(["", "## Attack Chains"])
    if not chains:
        lines.append("- None detected.")
    else:
        for chain in chains:
            lines.append(f"- {chain}")

    lines.extend(["", _endpoint_graph_section(ctx), ""])
    content = "\n".join(lines)
    path.write_text(content, encoding="utf-8")
    return path

export_md = export_markdown
