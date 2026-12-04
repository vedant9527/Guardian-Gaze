"""Python twin of src/lib/percolation.ts, used to score the full test set.

tests/parity.test.ts replays fixtures produced by export_demo.py and checks that
the TypeScript version escalates exactly the same flows.
"""

from __future__ import annotations

import math
from collections import Counter

import numpy as np


def duration_bucket(ms: float) -> str:
    if ms <= 0:
        return "0"
    if ms <= 100:
        return "<=100ms"
    if ms <= 1000:
        return "<=1s"
    if ms <= 10000:
        return "<=10s"
    return ">10s"


def node_keys_arrays(l7: np.ndarray, flags: np.ndarray, dur: np.ndarray) -> list[list[str]]:
    l7k = np.floor(l7 * 10 + 0.5).astype(np.int64)
    fk = np.floor(flags + 0.5).astype(np.int64)
    return [
        [f"L7_PROTO={a}", f"TCP_FLAGS={b}", f"FLOW_DURATION={duration_bucket(c)}"]
        for a, b, c in zip(l7k.tolist(), fk.tolist(), dur.tolist())
    ]


def node_threshold(mean: float, std: float, z: float) -> float:
    return mean + z * max(std, math.sqrt(mean), 1.0)


class PercolationDetector:
    def __init__(self, baseline: dict[str, tuple[float, float]], z: float, alpha: float, alpha_fired: float = 0.0):
        self.z = z
        self.alpha = alpha
        self.alpha_fired = alpha_fired
        self.stats = {k: [m, s * s] for k, (m, s) in baseline.items()}

    def threshold(self, node: str) -> float:
        s = self.stats.get(node)
        if s is None:
            return node_threshold(0.0, 0.0, self.z)
        return node_threshold(s[0], math.sqrt(s[1]), self.z)

    def process_window(self, flow_keys: list[list[str]]) -> set[str]:
        counts: Counter[str] = Counter()
        for keys in flow_keys:
            counts.update(keys)
        fired = {n for n, c in counts.items() if c > self.threshold(n)}
        self._update(counts, fired)
        return fired

    def _update(self, counts: Counter[str], fired: set[str]) -> None:
        for node in set(self.stats) | set(counts):
            a = self.alpha_fired if node in fired else self.alpha
            if a == 0:
                continue
            x = counts.get(node, 0)
            mean, var = self.stats.get(node, [0.0, 0.0])
            diff = x - mean
            self.stats[node] = [mean + a * diff, (1 - a) * (var + a * diff * diff)]


def window_ids(start_ms: np.ndarray, window_ms: int) -> np.ndarray:
    """Window index of each flow relative to the first flow (input sorted by time)."""
    return ((start_ms - start_ms[0]) // window_ms).astype(np.int64)


def build_baseline(keys: list[list[str]], win: np.ndarray) -> dict[str, tuple[float, float]]:
    """Mean and std of per-window node counts over windows that saw traffic
    (a node absent from such a window counts as zero; capture gaps are ignored)."""
    n_windows = max(len(np.unique(win)), 1)
    per_node: dict[str, Counter[int]] = {}
    for k, w in zip(keys, win.tolist()):
        for node in k:
            per_node.setdefault(node, Counter())[w] += 1
    baseline = {}
    for node, c in per_node.items():
        vals = np.zeros(n_windows)
        vals[: len(c)] = list(c.values())
        baseline[node] = (float(vals.mean()), float(vals.std()))
    return baseline


def run_filter(
    keys: list[list[str]], win: np.ndarray, baseline: dict, z: float, alpha: float, alpha_fired: float = 0.0
) -> np.ndarray:
    """Return a boolean array: True where the flow is escalated to the classifier."""
    det = PercolationDetector(baseline, z, alpha, alpha_fired)
    out = np.zeros(len(keys), dtype=bool)
    if len(keys) == 0:
        return out
    boundaries = np.flatnonzero(np.diff(win)) + 1
    starts = np.concatenate([[0], boundaries])
    ends = np.concatenate([boundaries, [len(keys)]])
    prev = None
    for s, e in zip(starts.tolist(), ends.tolist()):
        w = int(win[s])
        # Empty windows in between still count as quiet windows for the EMA.
        if prev is not None:
            for _ in range(min(w - prev - 1, 50)):
                det.process_window([])
        fired = det.process_window(keys[s:e])
        if fired:
            out[s:e] = [any(k in fired for k in ks) for ks in keys[s:e]]
        prev = w
    return out
