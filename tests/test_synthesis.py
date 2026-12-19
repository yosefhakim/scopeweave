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


    def test_synthesis_loop_runner_guardrails_and_jsonl(self):
        import json
        import tempfile
        from pathlib import Path
        from core.synthesis_loop import ArtifactSample, LoopGuardrails, SynthesisLoopRunner

        samples = [
            ArtifactSample("https://api.example.com/me", "{\"ok\":true}", "{\"user\":\"admin\",\"token\":\"xyz987\"}", True, [120.0, 125.0], [640.0, 690.0]),
            ArtifactSample("https://api.example.com/ping", "{\"ok\":true}", "{\"ok\":true}", False, [100.0, 102.0], [101.0, 103.0]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "synth.jsonl"
            runner = SynthesisLoopRunner(LoopGuardrails(max_iterations=4, max_runtime_seconds=5.0, log_path=str(log_path)))
            record = runner.run(samples, baseline_threshold=0.65)
            self.assertEqual(record["stop_reason"], "completed_bounds")
            self.assertEqual(record["iterations_executed"], 4)
            self.assertTrue(log_path.exists())
            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertEqual(parsed["sample_count"], 2)

            timeout_runner = SynthesisLoopRunner(LoopGuardrails(max_iterations=5, max_runtime_seconds=0.0, log_path=str(Path(tmp) / "timeout.jsonl")))
            timeout_rec = timeout_runner.run(samples)
            self.assertEqual(timeout_rec["stop_reason"], "runtime_budget_exceeded")
            self.assertEqual(timeout_rec["iterations_executed"], 0)

if __name__ == "__main__":
    unittest.main()
