from __future__ import annotations
import asyncio
import shutil
from core.models import AdapterResult, Finding, ScanContext, Severity

class ToolBridgeAdapter:
    def __init__(self, tool: str, args_template: list[str] | None = None, phase: str = "active") -> None:
        self.name = f"bridge:{tool}"
        self.phase = phase
        self.required_binary = tool
        self.args_template = args_template or []

    def is_available(self) -> bool:
        return shutil.which(self.required_binary) is not None

    async def run(self, ctx: ScanContext) -> AdapterResult:
        if not self.is_available():
            return AdapterResult(adapter_name=self.name, skipped=True, reason=f"missing binary: {self.required_binary}")
        cmd = [self.required_binary] + [a.replace("{target}", ctx.target.root) for a in self.args_template]
        try:
            proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max(ctx.timeout_sec, 30.0))
        except (asyncio.TimeoutError, OSError) as exc:
            return AdapterResult(adapter_name=self.name, skipped=True, reason=f"bridge error: {exc}")

        lines = [ln.strip() for ln in stdout.decode("utf-8", errors="ignore").splitlines() if ln.strip()]
        findings = [Finding(title=f"{self.required_binary} output", category="tool_bridge", severity=Severity.INFO, target=ctx.target.root, source_tool=self.name, confidence=0.6, evidence={"line": ln}) for ln in lines[:50]]
        return AdapterResult(adapter_name=self.name, findings=findings, artifacts={f"bridge:{self.required_binary}:lines": len(lines), f"bridge:{self.required_binary}:rc": proc.returncode, f"bridge:{self.required_binary}:stderr_len": len(stderr)})
