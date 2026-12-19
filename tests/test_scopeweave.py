import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from adapters.burp_har import BurpHarAdapter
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
        f = Finding(title="X", category="hdr", severity=Severity.LOW, target="https://example.com", source_tool="test", confidence=0.9)
        ctx = ScanContext(target=Target(root="example.com"), findings=[f, f])
        out = asyncio.run(Orchestrator([]).run(ctx))
        self.assertEqual(len(out.findings), 1)
        with tempfile.TemporaryDirectory() as tmp:
            p = export_sarif(out, str(Path(tmp) / "out.sarif"))
            self.assertTrue(p.exists())

    def test_burp_har_adapter(self):
        har = {"log": {"entries": [{"request": {"method": "GET", "url": "http://api.example.com/v1/user?id=1", "headers": [{"name": "Authorization", "value": "Bearer x"}]}}]}}
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "sample.har"
            hp.write_text(json.dumps(har), encoding="utf-8")
            ctx = ScanContext(target=Target(root="example.com"))
            out = asyncio.run(Orchestrator([BurpHarAdapter(str(hp))]).run(ctx))
            self.assertGreaterEqual(len(out.assets), 2)
            self.assertEqual(len(out.findings), 1)

    def test_scope_port_and_ipv6_normalization(self):
        from core.models import Target
        from core.scope import ScopeManager
        sm = ScopeManager(Target(root="example.com:8443", authorized=True))
        self.assertEqual(sm._host("api.example.com:8443/v1"), "api.example.com")
        self.assertIn("::1", sm._host("http://[::1]:8080/health"))
        self.assertIn("::1", sm._host("[::1]:8080"))

    def test_correlator_preserves_max_category_bonus(self):
        import core.correlator as corr_mod
        cats = {"authz_bypass", "headers"}
        max_bonus = max((corr_mod._CAT_BONUS.get(c, 1.0) for c in cats), default=1.0)
        self.assertGreaterEqual(max_bonus, 1.35)

    def test_burp_har_handles_invalid_json(self):
        import asyncio, tempfile
        from pathlib import Path as _P
        from adapters.burp_har import BurpHarAdapter
        from core.models import ScanContext, Target
        with tempfile.TemporaryDirectory() as td:
            bad = _P(td) / "broken.har"
            bad.write_text("{not valid json", encoding="utf-8")
            ctx = ScanContext(target=Target(root="example.com", authorized=True))
            res = asyncio.run(BurpHarAdapter(str(bad)).run(ctx))
            self.assertEqual(res.assets, [])


if __name__ == "__main__":
    unittest.main()
