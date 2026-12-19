import unittest
from core.diff_engine import HttpSnapshot, diff_with_math
from core.synthesis_engine import TimingSample, anomaly_score, shannon_entropy

class SynthesisTests(unittest.TestCase):
    def test_entropy_and_timing(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertGreater(shannon_entropy("aB9!xZ#2qL"), shannon_entropy("aaaaaaa"))
        t_base = TimingSample("/api", [100.0, 110.0, 105.0])
        t_var = TimingSample("/api", [500.0, 520.0, 510.0])
        self.assertAlmostEqual(t_base.mean(), 105.0)
        self.assertGreater(t_var.jitter(), 0.0)
        scores = anomaly_score("{\"ok\":true}", "{\"user\":\"admin\",\"token\":\"xyz987\"}", t_base, t_var)
        self.assertGreaterEqual(scores["anomaly_score"], 0.65)

    def test_diff_with_math_hook(self):
        base = HttpSnapshot("https://api.example.com/me", 200, {"content-security-policy": "default-src 'self'", "x-frame-options": "DENY", "strict-transport-security": "max-age=3600"}, "{\"ok\":true}", "base")
        var = HttpSnapshot("https://api.example.com/me", 200, {"content-security-policy": "default-src 'self'", "x-frame-options": "DENY", "strict-transport-security": "max-age=3600"}, "{\"user\":\"admin\",\"token\":\"xyz987\"}", "var")
        findings = diff_with_math(base, var, TimingSample("/api", [120, 125]), TimingSample("/api", [640, 690]))
        self.assertTrue(any(f.category == "anomaly_math" for f in findings))


    def test_endpoint_graph_analyzer(self):
        from core.graph_analyzer import EndpointGraphAnalyzer
        from core.models import Asset, AssetType, ScanContext, Target
        ctx = ScanContext(target=Target(root="example.com"), assets=[Asset(type=AssetType.URL, value="https://api.example.com/v1/user", source="har"), Asset(type=AssetType.PARAMETER, value="https://api.example.com/v1/user?id", source="har")])
        summary = EndpointGraphAnalyzer().analyze(ctx)
        self.assertEqual(summary["host_count"], 1)
        self.assertIn("api.example.com/v1/user", summary["parameterized_paths"])


    def test_endpoint_graph_analyzer(self):
        from core.graph_analyzer import EndpointGraphAnalyzer
        from core.models import Asset, AssetType, ScanContext, Target
        ctx = ScanContext(target=Target(root="example.com"), assets=[Asset(type=AssetType.URL, value="https://api.example.com/v1/user", source="har"), Asset(type=AssetType.PARAMETER, value="https://api.example.com/v1/user?id", source="har")])
        summary = EndpointGraphAnalyzer().analyze(ctx)
        self.assertEqual(summary["host_count"], 1)
        self.assertIn("api.example.com/v1/user", summary["parameterized_paths"])

if __name__ == "__main__":
    unittest.main()
