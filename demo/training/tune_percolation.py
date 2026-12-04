"""Choose the percolation settings on TRAINING time blocks only.

The filter's job is to cut the traffic that needs classifying while still
passing attack flows through. For each setting we report, on the training
blocks, the share of all flows escalated and the share of attack flows
escalated. The test blocks are not touched here.

Usage: python3 training/tune_percolation.py
"""

from __future__ import annotations

import itertools
import os

import numpy as np
import pandas as pd

from common import OUT_DIR
from percolation import build_baseline, node_keys_arrays, run_filter, window_ids
from split import assign_split

WINDOW_MS = 5_000
GRID = {"z": [1.645, 2.326, 3.09], "alpha_fired": [0.2, 0.02, 0.0]}  # alpha (quiet nodes) stays 0.2


def main() -> None:
    rows = []
    for name, short in {"NF-CICIDS2018-v3": "CSE-CIC-IDS2018", "NF-UNSW-NB15-v3": "UNSW-NB15"}.items():
        df = pd.read_parquet(os.path.join(OUT_DIR, f"{name}.parquet"))
        df["split"], _ = assign_split(df)
        tr = df[df.split == "train"].reset_index(drop=True)
        keys = node_keys_arrays(tr.L7_PROTO.to_numpy(), tr.TCP_FLAGS.to_numpy(), tr.FLOW_DURATION_MILLISECONDS.to_numpy())
        ts = tr.FLOW_START_MILLISECONDS.to_numpy()
        ben = np.flatnonzero(tr.Label.to_numpy() == 0)
        baseline = build_baseline([keys[i] for i in ben], window_ids(ts[ben], WINDOW_MS))
        y = tr.Label.to_numpy()
        seg = np.concatenate([[0], np.flatnonzero(np.diff(ts) > 60_000) + 1, [len(ts)]])
        for z, af in itertools.product(GRID["z"], GRID["alpha_fired"]):
            esc = np.zeros(len(tr), dtype=bool)
            for s, e in zip(seg[:-1], seg[1:]):
                esc[s:e] = run_filter(keys[s:e], window_ids(ts[s:e], WINDOW_MS), baseline, z, 0.2, af)
            rows.append({"dataset": short, "z": z, "alpha_fired": af,
                         "escalated": esc.mean(), "attack_escalated": esc[y == 1].mean() if y.sum() else np.nan,
                         "benign_escalated": esc[y == 0].mean()})
            print(rows[-1])
    out = pd.DataFrame(rows)
    out.to_csv(os.path.join(OUT_DIR, "percolation_tuning.csv"), index=False)
    print(out.to_string(index=False))


if __name__ == "__main__":
    main()
