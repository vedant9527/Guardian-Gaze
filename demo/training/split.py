"""Time-based train/test split.

Held-out (test) time blocks, per dataset:
  * the ONSET of every attack episode: from LEAD_MS before the episode starts
    through the first 30% of its duration (an episode = one attack type on one
    capture day);
  * the final 30% of every capture day.
Everything else is training data, except a PURGE_MS buffer on both sides of
every test block, which is dropped from training so that flows right next to a
test block never leak into training.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

LEAD_MS = 2 * 60_000
PURGE_MS = 60_000
TEST_FRACTION = 0.30


def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]


def test_blocks(df: pd.DataFrame) -> list[tuple[int, int]]:
    ts = df["FLOW_START_MILLISECONDS"].to_numpy()
    day = pd.to_datetime(ts, unit="ms").normalize()
    blocks: list[tuple[int, int]] = []
    frame = pd.DataFrame({"ts": ts, "day": day, "attack": df["Attack"].to_numpy(), "label": df["Label"].to_numpy()})
    for _, g in frame.groupby("day"):
        s, e = int(g.ts.min()), int(g.ts.max())
        blocks.append((int(s + (1 - TEST_FRACTION) * (e - s)), e + 1))
        for _, ga in g[g.label == 1].groupby("attack"):
            a0, a1 = int(ga.ts.min()), int(ga.ts.max())
            blocks.append((a0 - LEAD_MS, int(a0 + TEST_FRACTION * (a1 - a0)) + 1))
    return merge_intervals(blocks)


def assign_split(df: pd.DataFrame) -> tuple[np.ndarray, list[tuple[int, int]]]:
    """Return (split array of 'train' | 'test' | 'purge', merged test blocks)."""
    ts = df["FLOW_START_MILLISECONDS"].to_numpy()
    blocks = test_blocks(df)
    split = np.full(len(ts), "train", dtype=object)
    for s, e in blocks:
        purge = (ts >= s - PURGE_MS) & (ts < e + PURGE_MS)
        split[purge & (split == "train")] = "purge"
    for s, e in blocks:
        split[(ts >= s) & (ts < e)] = "test"
    return split, blocks
