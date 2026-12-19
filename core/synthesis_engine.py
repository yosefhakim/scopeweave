from __future__ import annotations
import math
from collections import Counter
from dataclasses import dataclass

@dataclass
class TimingSample:
    url: str
    durations_ms: list[float]

    def mean(self) -> float:
        return sum(self.durations_ms) / len(self.durations_ms) if self.durations_ms else 0.0

    def jitter(self) -> float:
        if len(self.durations_ms) < 2:
            return 0.0
        m = self.mean()
        var = sum((x - m) ** 2 for x in self.durations_ms) / len(self.durations_ms)
        return math.sqrt(var)

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text.encode("utf-8", errors="ignore"))
    total = sum(counts.values())
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

def anomaly_score(base_body: str, var_body: str, base_timing: TimingSample | None = None, var_timing: TimingSample | None = None) -> dict[str, float]:
    h_base = shannon_entropy(base_body)
    h_var = shannon_entropy(var_body)
    entropy_delta = round(abs(h_var - h_base), 4)
    len_ratio = round(len(var_body) / max(1, len(base_body)), 4)
    timing_delta_ms = 0.0
    if base_timing and var_timing:
        timing_delta_ms = round(abs(var_timing.mean() - base_timing.mean()), 2)
    score = min(1.0, round(entropy_delta * 0.15 + abs(1.0 - len_ratio) * 0.4 + min(timing_delta_ms / 1000.0, 0.45), 4))
    return {"entropy_delta": entropy_delta, "len_ratio": len_ratio, "timing_delta_ms": timing_delta_ms, "anomaly_score": score}
