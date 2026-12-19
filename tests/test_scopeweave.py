import asyncio
import tempfile
import unittest
from pathlib import Path
from core.correlator import Correlator
from core.diff_engine import DiffEngine, HttpSnapshot
from core.models import Asset, AssetType, Finding, ScanContext, Severity, Target
from core.orchestrator import Orchestrator
from core.scope import ScopeManager
from reports.sarif_exporter import export_sarif

class ScopeWeaveTests(unittest.TestCase):
    def test_scope_rules(self):
        scope = ScopeManager(Target(root="example.com", include=["*.example.com"], exclude=["admin.example.com"]))
        self.assertTrue(scope.is_in_scope("https://api.example.com/v1"))
        self.assertFalse(scope.is_in_scope("https://admin.example.com/v1"))
        self.assertFalse(scope.is_in_scope("https://evil.com"))

    def test_diff_and_correlation(self):
        base = HttpSnapshot("https://api.example.com/me", 403, {}, "{}", "anon")
        var = HttpSnapshot("https://api.example.com/me", 200, {}, "{\"id\":1}", "user_b")
        findings = DiffEngine().compare(base, var)
        ctx = ScanContext(target=Target(root="example.com"), assets=[Asset(type=AssetType.URL, value="https://api.example.com/me", source="har")], findings=findings)
        summary = Correlator().correlate(ctx)
        self.assertGreater(len(findings), 0)
        self.assertEqual(summary["hosts_with_findings"], 1)

    def test_orchestrator_dedup_and_sarif(self):
        ctx = ScanContext(target=Target(root="example.com"), findings=[Finding(title="X", category="hdr", severity=Severity.LOW, target="https://example.com", source_tool="test", confidence=0.9)])
        out = asyncio.run(Orchestrator([]).run(ctx))
        with tempfile.TemporaryDirectory() as tmp:
            p = export_sarif(out, str(Path(tmp) / "out.sarif"))
            self.assertTrue(p.exists())

if __name__ == "__main__":
    unittest.main()
