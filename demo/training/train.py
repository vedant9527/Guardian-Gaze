"""Step 2: train the classifier, measure it on held-out time blocks, and test
the percolation pre-filter. Writes:

  public/data/model.json      tree ensemble for the browser
  public/data/metrics.json    every number shown on the page
  training/out/test.parquet   held-out flows (used by export_demo.py)

Usage (from the repo root):
    python3 training/train.py
"""

from __future__ import annotations

import json
import os
import time

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import roc_auc_score

from common import FEATURES, OUT_DIR, PUBLIC_DATA
from percolation import build_baseline, node_keys_arrays, run_filter, window_ids
from split import assign_split

SEED = 42
DATASETS = {"NF-CICIDS2018-v3": "CSE-CIC-IDS2018", "NF-UNSW-NB15-v3": "UNSW-NB15"}
MAX_BENIGN_TRAIN = 2_000_000  # per dataset; attacks are all kept (capped per type)
MAX_PER_ATTACK_TRAIN = 150_000
THRESHOLD = 0.5
# Percolation settings. ORIGINAL_PERC mirrors guitest5.py (95% confidence, every
# node updated at alpha = 0.2). PERC was chosen by tune_percolation.py on the
# TRAINING blocks with the rule "pass >= 90% of attack flows on both networks,
# then pass the least traffic".
ORIGINAL_PERC = {"windowMs": 5_000, "z": 1.645, "alpha": 0.2, "alphaFired": 0.2}
PERC = {"windowMs": 5_000, "z": 2.326, "alpha": 0.2, "alphaFired": 0.0}
XGB_PARAMS = dict(n_estimators=150, max_depth=6, learning_rate=0.1, tree_method="hist", random_state=SEED, n_jobs=8)


def load() -> pd.DataFrame:
    frames = []
    for name, short in DATASETS.items():
        df = pd.read_parquet(os.path.join(OUT_DIR, f"{name}.parquet"))
        df["dataset"] = short
        df["split"], blocks = assign_split(df)
        print(f"{short}: {len(df):,} flows, {len(blocks)} test blocks, split={df['split'].value_counts().to_dict()}")
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def training_sample(df: pd.DataFrame) -> pd.DataFrame:
    rng = np.random.default_rng(SEED)
    parts = []
    for _, g in df[df.split == "train"].groupby("dataset"):
        ben = g[g.Label == 0]
        parts.append(ben.sample(min(len(ben), MAX_BENIGN_TRAIN), random_state=SEED))
        for _, ga in g[g.Label == 1].groupby("Attack"):
            parts.append(ga.sample(min(len(ga), MAX_PER_ATTACK_TRAIN), random_state=SEED))
    out = pd.concat(parts)
    return out.iloc[rng.permutation(len(out))]


def fit(train: pd.DataFrame, features: list[str]) -> xgb.XGBClassifier:
    pos = train.Label.sum()
    model = xgb.XGBClassifier(**XGB_PARAMS, scale_pos_weight=(len(train) - pos) / pos)
    model.fit(train[features].to_numpy(np.float32), train.Label.to_numpy())
    return model


def binary_metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "flows": int(len(y)),
        "attacks": int(y.sum()),
        "accuracy": (tp + tn) / len(y),
        "precision": prec,
        "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "falsePositiveRate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }


def per_attack_recall(test: pd.DataFrame, pred: np.ndarray) -> dict:
    out = {}
    for (ds, attack), idx in test[test.Label == 1].groupby(["dataset", "Attack"]).groups.items():
        p = pred[test.index.get_indexer(idx)]
        out[f"{ds}|{attack}"] = {"flows": int(len(p)), "recall": float(p.mean())}
    return out


def export_model(model: xgb.XGBClassifier, features: list[str], path: str) -> None:
    booster = model.get_booster()
    base = float(json.loads(booster.save_config())["learner"]["learner_model_param"]["base_score"])
    base_margin = float(np.log(base / (1 - base)))
    trees = []
    for raw in booster.get_dump(dump_format="json"):
        node = json.loads(raw)
        f, t, l, r = [], [], [], []

        def visit(n: dict) -> int:
            i = len(f)
            f.append(-1), t.append(0.0), l.append(-1), r.append(-1)
            if "leaf" in n:
                t[i] = float(n["leaf"])
                return i
            f[i] = int(n["split"][1:]) if n["split"].startswith("f") else features.index(n["split"])
            t[i] = float(n["split_condition"])
            kids = {c["nodeid"]: c for c in n["children"]}
            l[i] = visit(kids[n["yes"]])
            r[i] = visit(kids[n["no"]])
            return i

        visit(node)
        trees.append({"f": f, "t": t, "l": l, "r": r})
    with open(path, "w") as fh:
        json.dump({"features": features, "base": base_margin, "threshold": THRESHOLD, "trees": trees}, fh, separators=(",", ":"))


def percolation_eval(test: pd.DataFrame, pred: np.ndarray, baselines: dict, perc: dict) -> tuple[dict, np.ndarray]:
    """Run the filter over each contiguous held-out block; compare with model-only."""
    escalated = np.zeros(len(test), dtype=bool)
    results = {}
    for ds, g in test.groupby("dataset", sort=False):
        pos = test.index.get_indexer(g.index)
        ts = g.FLOW_START_MILLISECONDS.to_numpy()
        # A new block starts wherever there is a gap longer than the purge buffer.
        block_starts = np.concatenate([[0], np.flatnonzero(np.diff(ts) > 60_000) + 1, [len(ts)]])
        keys_all = node_keys_arrays(g.L7_PROTO.to_numpy(), g.TCP_FLAGS.to_numpy(), g.FLOW_DURATION_MILLISECONDS.to_numpy())
        for s, e in zip(block_starts[:-1], block_starts[1:]):
            win = window_ids(ts[s:e], perc["windowMs"])
            escalated[pos[s:e]] = run_filter(keys_all[s:e], win, baselines[ds], perc["z"], perc["alpha"], perc["alphaFired"])
        y = g.Label.to_numpy()
        esc = escalated[pos]
        model_only = pred[pos]
        pipeline = model_only & esc
        results[ds] = {
            "escalatedShare": float(esc.mean()),
            "attackFlowsEscalated": float(esc[y == 1].mean()),
            "benignFlowsEscalated": float(esc[y == 0].mean()),
            "modelOnly": binary_metrics(y, model_only.astype(int)),
            "withPercolation": binary_metrics(y, pipeline.astype(int)),
        }
    return results, escalated


def main() -> None:
    t0 = time.time()
    df = load()
    train = training_sample(df)
    test = df[df.split == "test"].reset_index(drop=True)
    print(f"train sample {len(train):,} ({int(train.Label.sum()):,} attacks); test {len(test):,} ({int(test.Label.sum()):,} attacks)")

    metrics: dict = {"generatedAt": time.strftime("%Y-%m-%d"), "features": FEATURES, "threshold": THRESHOLD,
                     "percolation": PERC, "xgboost": {k: v for k, v in XGB_PARAMS.items() if k != "n_jobs"},
                     "trainFlows": int(len(train)), "testFlows": int(len(test))}

    model = fit(train, FEATURES)
    proba = model.predict_proba(test[FEATURES].to_numpy(np.float32))[:, 1]
    pred = (proba >= THRESHOLD).astype(int)
    y = test.Label.to_numpy()
    metrics["heldOut"] = {"all": {**binary_metrics(y, pred), "rocAuc": float(roc_auc_score(y, proba))}}
    for ds, g in test.groupby("dataset"):
        i = g.index.to_numpy()
        metrics["heldOut"][ds] = {**binary_metrics(y[i], pred[i]), "rocAuc": float(roc_auc_score(y[i], proba[i]))}
    metrics["perAttackRecall"] = per_attack_recall(test, pred)
    print(json.dumps(metrics["heldOut"], indent=1))

    # Ablation: the original feature list includes L4_SRC_PORT, which can act as
    # a shortcut (attack tools pick source ports differently). Measure without it.
    no_port = [f for f in FEATURES if f != "L4_SRC_PORT"]
    m2 = fit(train, no_port)
    p2 = (m2.predict_proba(test[no_port].to_numpy(np.float32))[:, 1] >= THRESHOLD).astype(int)
    metrics["ablationWithoutSrcPort"] = {ds: binary_metrics(y[g.index], p2[g.index]) for ds, g in test.groupby("dataset")}
    print("without L4_SRC_PORT:", {k: round(v["f1"], 4) for k, v in metrics["ablationWithoutSrcPort"].items()})

    # Percolation baselines: per-window node counts of BENIGN training flows, per network.
    baselines = {}
    for ds, g in df[(df.split == "train") & (df.Label == 0)].groupby("dataset"):
        ts = g.FLOW_START_MILLISECONDS.to_numpy()
        keys = node_keys_arrays(g.L7_PROTO.to_numpy(), g.TCP_FLAGS.to_numpy(), g.FLOW_DURATION_MILLISECONDS.to_numpy())
        baselines[ds] = build_baseline(keys, window_ids(ts, PERC["windowMs"]))
    perc, escalated = percolation_eval(test, pred.astype(bool), baselines, PERC)
    metrics["percolationTest"] = perc
    metrics["percolationOriginal"], _ = percolation_eval(test, pred.astype(bool), baselines, ORIGINAL_PERC)
    metrics["percolationOriginalSettings"] = ORIGINAL_PERC
    tuning = os.path.join(OUT_DIR, "percolation_tuning.csv")
    if os.path.exists(tuning):
        metrics["percolationTuningOnTrain"] = pd.read_csv(tuning).to_dict(orient="records")
    for name in ("percolationTest", "percolationOriginal"):
        print(name, {d: (round(v["escalatedShare"], 3), round(v["attackFlowsEscalated"], 3)) for d, v in metrics[name].items()})

    os.makedirs(PUBLIC_DATA, exist_ok=True)
    export_model(model, FEATURES, os.path.join(PUBLIC_DATA, "model.json"))
    with open(os.path.join(OUT_DIR, "baselines.json"), "w") as fh:
        json.dump(baselines, fh)
    test = test.assign(proba=proba, escalated=escalated)
    test.to_parquet(os.path.join(OUT_DIR, "test.parquet"), index=False)
    with open(os.path.join(PUBLIC_DATA, "metrics.json"), "w") as fh:
        json.dump(metrics, fh, indent=1)
    print(f"done in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
