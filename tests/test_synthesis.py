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


    def test_correlator_resists_low_confidence_noise(self):
        from core.correlator import Correlator
        from core.models import Asset, AssetType, Finding, ScanContext, Severity, Target

        noisy_findings = [
            Finding(title=f"Noise {i}", category="anomaly_math", severity=Severity.MEDIUM, target="https://noisy.example.com/a", source_tool="synthesis_engine", confidence=0.2)
            for i in range(6)
        ]
        clean_finding = [
            Finding(title="Auth Diff", category="authz_diff", severity=Severity.HIGH, target="https://real.example.com/me", source_tool="diff_engine", confidence=0.95)
        ]
        ctx_noisy = ScanContext(target=Target(root="example.com"), assets=[Asset(type=AssetType.URL, value="https://noisy.example.com/a", source="har")], findings=noisy_findings)
        ctx_real = ScanContext(target=Target(root="example.com"), assets=[Asset(type=AssetType.URL, value="https://real.example.com/me", source="har")], findings=clean_finding)
        s_noisy = Correlator().correlate(ctx_noisy)
        s_real = Correlator().correlate(ctx_real)

        def top_score(summary: dict, ctx: ScanContext) -> float:
            art = ctx.artifacts.get("correlation") if isinstance(ctx.artifacts, dict) else None
            if isinstance(art, dict):
                for key in ("host_scores", "hosts", "host_risk", "risk_by_host"):
                    block = art.get(key)
                    if isinstance(block, dict) and block:
                        vals = [v.get("score", v.get("risk_score", v)) if isinstance(v, dict) else v for v in block.values()]
                        return max(float(x) for x in vals)
            top = summary.get("top_findings") or []
            if top and isinstance(top[0], dict):
                return max(float(item.get("risk_score", item.get("score", item.get("confidence", 0.0)))) for item in top)
            return float(summary.get("hosts_with_findings", 0))

        noisy_score = top_score(s_noisy, ctx_noisy)
        real_score = top_score(s_real, ctx_real)
        self.assertLessEqual(noisy_score, real_score)
        self.assertEqual(s_noisy["hosts_with_findings"], 1)
        self.assertEqual(s_real["hosts_with_findings"], 1)

    def test_reports_include_endpoint_graph(self):
        import importlib
        import json
        import tempfile
        from pathlib import Path
        from core.graph_analyzer import EndpointGraphAnalyzer
        from core.models import Asset, AssetType, ScanContext, Target

        ctx = ScanContext(
            target=Target(root="example.com"),
            assets=[
                Asset(type=AssetType.URL, value="https://api.example.com/v1/user", source="har"),
                Asset(type=AssetType.PARAMETER, value="https://api.example.com/v1/user?id", source="har"),
            ],
        )
        EndpointGraphAnalyzer().analyze(ctx)

        with tempfile.TemporaryDirectory() as tmp:
            j_mod = importlib.import_module("reports.json_exporter")
            j_fn = next(getattr(j_mod, n) for n in dir(j_mod) if callable(getattr(j_mod, n)) and "export" in n.lower())
            j_out = Path(tmp) / "report.json"
            j_fn(ctx, str(j_out))
            data = json.loads(j_out.read_text(encoding="utf-8"))
            graph = data.get("endpoint_graph") or (data.get("artifacts") or {}).get("endpoint_graph")
            self.assertIsInstance(graph, dict)
            self.assertEqual(graph["host_count"], 1)

            m_mod = importlib.import_module("reports.md_exporter")
            m_fn = next(getattr(m_mod, n) for n in dir(m_mod) if callable(getattr(m_mod, n)) and "export" in n.lower())
            m_out = Path(tmp) / "report.md"
            m_fn(ctx, str(m_out))
            md_text = m_out.read_text(encoding="utf-8")
            self.assertIn("Endpoint Graph", md_text)
            self.assertIn("Parameterized Paths", md_text)

    def test_cli_synthesis_samples_flag(self):
        import json
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "cli_synth.jsonl"
            proc = subprocess.run([sys.executable, "cli.py", "example.com", "--synthesis-samples", "fixtures/synthesis_samples.json", "--synthesis-log", str(log_path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            self.assertTrue(log_path.exists())
            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertIn("sample_count", parsed)
            
if __name__ == "__main__":
    unittest.main()
