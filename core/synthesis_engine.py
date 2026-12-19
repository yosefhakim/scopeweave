from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]+")
_MAX_EXACT_EDIT_LEN = 256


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


def jaccard_similarity(a: str, b: str) -> float:
    tokens_a = set(_TOKEN_RE.findall(a.lower()))
    tokens_b = set(_TOKEN_RE.findall(b.lower()))
    if not tokens_a and not tokens_b:
        return 1.0
    union = tokens_a | tokens_b
    return round(len(tokens_a & tokens_b) / len(union), 4) if union else 0.0


def cosine_similarity(a: str, b: str) -> float:
    counts_a = Counter(_TOKEN_RE.findall(a.lower()))
    counts_b = Counter(_TOKEN_RE.findall(b.lower()))
    if not counts_a and not counts_b:
        return 1.0
    if not counts_a or not counts_b:
        return 0.0
    dot = sum(counts_a[t] * counts_b[t] for t in counts_a.keys() & counts_b.keys())
    mag_a = math.sqrt(sum(v * v for v in counts_a.values()))
    mag_b = math.sqrt(sum(v * v for v in counts_b.values()))
    if mag_a == 0.0 or mag_b == 0.0:
        return 0.0
    return round(dot / (mag_a * mag_b), 4)


def normalized_edit_distance(a: str, b: str) -> float:
    if a == b:
        return 0.0
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 0.0
    if max_len > _MAX_EXACT_EDIT_LEN:
        return round(1.0 - SequenceMatcher(None, a, b).ratio(), 4)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        prev = curr
    return round(prev[-1] / max_len, 4)


def signal_decay(weight: float, age_seconds: float, half_life_seconds: float = 3600.0) -> float:
    return weight * (0.5 ** (max(0.0, age_seconds) / max(1e-9, half_life_seconds)))


def anomaly_score(
    base_body: str,
    var_body: str,
    base_timing: TimingSample | None = None,
    var_timing: TimingSample | None = None,
) -> dict[str, float]:
    h_base = shannon_entropy(base_body)
    h_var = shannon_entropy(var_body)
    entropy_delta = round(abs(h_var - h_base), 4)
    len_ratio = round(len(var_body) / max(1, len(base_body)), 4)
    len_diff = round(abs(len(var_body) - len(base_body)) / max(1, len(var_body), len(base_body)), 4)
    timing_delta_ms = 0.0
    timing_component = 0.0
    if base_timing and var_timing:
        timing_delta_ms = round(abs(var_timing.mean() - base_timing.mean()), 2)
        timing_component = min(timing_delta_ms / 1000.0, 0.45)
        jitter = base_timing.jitter()
        if jitter > 0.0 and timing_delta_ms > 0.0:
            timing_component *= timing_delta_ms / (timing_delta_ms + jitter)
    score = min(1.0, round(entropy_delta * 0.15 + len_diff * 0.4 + timing_component, 4))
    return {
        "entropy_delta": entropy_delta,
        "len_ratio": len_ratio,
        "len_diff": len_diff,
        "timing_delta_ms": timing_delta_ms,
        "anomaly_score": score,
    }
