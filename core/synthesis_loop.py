from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from core.synthesis_engine import TimingSample, anomaly_score


@dataclass(frozen=True)
class ArtifactSample:
    target: str
    base_body: str
    var_body: str
    expected_anomaly: bool
    base_timing_ms: list[float] | None = None
    var_timing_ms: list[float] | None = None


@dataclass(frozen=True)
class LoopGuardrails:
    max_iterations: int = 8
    max_runtime_seconds: float = 5.0
    min_threshold: float = 0.35
    max_threshold: float = 0.90
    fp_penalty: float = 2.0
    log_path: str = "artifacts/synthesis_log.jsonl"


@dataclass
class CandidateEvaluation:
    iteration: int
    threshold: float
    tp: int
    fp: int
    fn: int
    tn: int
    objective_score: float
    accepted: bool
    reason: str


class SynthesisLoopRunner:
    """Bounded autonomous threshold evaluator over recorded scan artifacts."""

    def __init__(self, guardrails: LoopGuardrails | None = None) -> None:
        self.guardrails = guardrails or LoopGuardrails()

    def _build_candidates(self) -> list[float]:
        g = self.guardrails
        steps = max(1, g.max_iterations - 1)
        span = max(0.0, g.max_threshold - g.min_threshold)
        return [round(g.min_threshold + (span * i / steps), 4) for i in range(g.max_iterations)]

    def _score_sample(self, sample: ArtifactSample) -> float:
        base_t = TimingSample(sample.target, sample.base_timing_ms) if sample.base_timing_ms else None
        var_t = TimingSample(sample.target, sample.var_timing_ms) if sample.var_timing_ms else None
        metrics = anomaly_score(sample.base_body, sample.var_body, base_t, var_t)
        return float(metrics["anomaly_score"])

    def run(
        self,
        samples: Iterable[ArtifactSample],
        *,
        baseline_threshold: float = 0.65,
    ) -> dict:
        g = self.guardrails
        sample_list = list(samples)
        started = time.monotonic()

        scores = [self._score_sample(s) for s in sample_list]
        candidates = self._build_candidates()

        best_eval: CandidateEvaluation | None = None
        evaluations: list[CandidateEvaluation] = []
        stop_reason = "completed_bounds"

        for idx, threshold in enumerate(candidates, start=1):
            elapsed = time.monotonic() - started
            if elapsed > g.max_runtime_seconds:
                stop_reason = "runtime_budget_exceeded"
                break

            tp = fp = fn = tn = 0
            for sample, score in zip(sample_list, scores):
                predicted = score >= threshold
                if predicted and sample.expected_anomaly:
                    tp += 1
                elif predicted and not sample.expected_anomaly:
                    fp += 1
                elif not predicted and sample.expected_anomaly:
                    fn += 1
                else:
                    tn += 1

            objective = round(float(tp) - (g.fp_penalty * fp) - (0.5 * fn), 4)
            accepted = (best_eval is None) or (objective > best_eval.objective_score)
            reason = "new_best_objective" if accepted else "below_current_best"

            ev = CandidateEvaluation(
                iteration=idx,
                threshold=threshold,
                tp=tp,
                fp=fp,
                fn=fn,
                tn=tn,
                objective_score=objective,
                accepted=accepted,
                reason=reason,
            )
            evaluations.append(ev)
            if accepted:
                best_eval = ev

        selected_threshold = best_eval.threshold if best_eval else baseline_threshold
        record = {
            "timestamp_monotonic": round(time.monotonic() - started, 4),
            "stop_reason": stop_reason,
            "sample_count": len(sample_list),
            "iterations_executed": len(evaluations),
            "baseline_threshold": baseline_threshold,
            "selected_threshold": selected_threshold,
            "best_evaluation": asdict(best_eval) if best_eval else None,
            "evaluations": [asdict(e) for e in evaluations],
        }

        log_file = Path(g.log_path)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        return record
