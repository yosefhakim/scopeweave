from __future__ import annotations
from pathlib import Path
from core.models import ScanContext

def export_md(ctx: ScanContext, output_path: str = "reports/scopeweave.md") -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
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
        for f in ctx.findings:
            lines.append(f"- **[{f.severity.value.upper()}]** {f.title} — `{f.target}` (`{f.source_tool}`, conf={f.confidence})")
    corr = ctx.artifacts.get("correlation") or {}
    chains = corr.get("attack_chains") or []
    lines.extend(["", "## Attack Chains"])
    if not chains:
        lines.append("- None detected.")
    else:
        for c in chains:
            lines.append(f"- **{c['host']}** — score `{c['risk_score']}` ({ ', '.join(c['categories']) })")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out
