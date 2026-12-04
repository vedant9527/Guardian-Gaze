"""Step 1: read the raw NetFlow v3 CSVs and write slim Parquet files.

Usage (from the repo root):
    python3 training/prepare.py

Reads data-raw/**/NF-*-v3.csv, keeps only the columns the demo needs and writes
training/out/<dataset>.parquet. The raw CSVs are never deployed.
"""

from __future__ import annotations

import glob
import os

import pandas as pd

from common import DISPLAY_COLUMNS, FEATURES, OUT_DIR, RAW_DIR

KEEP = ["FLOW_START_MILLISECONDS", *DISPLAY_COLUMNS, *FEATURES, "Label", "Attack"]


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    paths = sorted(glob.glob(os.path.join(RAW_DIR, "**", "NF-*-v3.csv"), recursive=True))
    if not paths:
        raise SystemExit(f"No NF-*-v3.csv files under {RAW_DIR}. See README for download links.")
    for path in paths:
        name = os.path.basename(path).replace(".csv", "")
        print(f"reading {path}")
        frames = []
        for chunk in pd.read_csv(path, usecols=KEEP, chunksize=2_000_000, low_memory=False):
            chunk["Attack"] = chunk["Attack"].astype(str).str.strip()
            frames.append(chunk)
        df = pd.concat(frames, ignore_index=True)
        df = df.sort_values("FLOW_START_MILLISECONDS", kind="stable").reset_index(drop=True)
        out = os.path.join(OUT_DIR, f"{name}.parquet")
        df.to_parquet(out, index=False)
        print(f"  {len(df):,} flows -> {out}")
        print(df["Attack"].value_counts().to_string())


if __name__ == "__main__":
    main()
