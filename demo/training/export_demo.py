"""Step 3: cut the demo scenarios out of the HELD-OUT flows and write the
browser data files plus test fixtures.

  public/data/scenarios.json        replayable attack onsets + benign stream
  public/data/sample-flows.csv      a small held-out CSV for the upload box
  tests/fixtures/*.json             parity fixtures for the TypeScript tests

Every flow written here comes from training/out/test.parquet, i.e. from time
blocks the model never trained on. Usage: python3 training/export_demo.py
"""

from __future__ import annotations

import json
import os

import numpy as np
import pandas as pd

from common import DISPLAY_COLUMNS, FEATURES, OUT_DIR, PUBLIC_DATA, ROOT
from percolation import node_keys_arrays, run_filter, window_ids

with open(os.path.join(PUBLIC_DATA, "metrics.json")) as _fh:
    PERC = json.load(_fh)["percolation"]
LEAD_MS = 40_000
ATTACK_MS = 45_000
MAX_FLOWS = 9_000
FIXTURES = os.path.join(ROOT, "tests", "fixtures")

SCENARIOS = [
    ("ssh-brute", "CSE-CIC-IDS2018", "SSH-Bruteforce", "SSH password guessing",
     "An attacker machine tries thousands of SSH logins against one server (Patator)."),
    ("dos-hulk", "CSE-CIC-IDS2018", "DoS_attacks-Hulk", "HTTP flood (DoS Hulk)",
     "One host floods a web server with unique, uncacheable HTTP requests."),
    ("ddos-loic", "CSE-CIC-IDS2018", "DDoS_attacks-LOIC-HTTP", "Distributed HTTP flood (LOIC)",
     "Many hosts flood a web server with HTTP requests at the same time."),
    ("dos-slowloris", "CSE-CIC-IDS2018", "DoS_attacks-Slowloris", "Slowloris",
     "Holds many web connections open by sending partial requests very slowly."),
    ("ftp-brute", "CSE-CIC-IDS2018", "FTP-BruteForce", "FTP password guessing",
     "Rapid-fire login attempts against an FTP server."),
    ("bot", "CSE-CIC-IDS2018", "Bot", "Botnet traffic (Ares)",
     "Infected machines check in with a command-and-control server. This clip is 30 minutes into the botnet run, still inside the held-out block."),
    ("infiltration", "CSE-CIC-IDS2018", "Infilteration", "Hard case: infiltration",
     "An infected inside machine scans and probes the network. This is a known weak spot: most of these flows look like normal traffic to the model."),
    ("unsw-mixed", "UNSW-NB15", None, "Mixed attacks, different network",
     "A second test network (UNSW-NB15) with exploits, fuzzing and scans mixed into normal traffic."),
]
# Clips that start part-way into a held-out block instead of at the attack onset (ms after onset).
OFFSET_MS = {"bot": 30 * 60_000, "unsw-mixed": 60 * 60_000}
MIN_LEAD_MS = 10_000
# Per-clip overrides: DoS Hulk opens with ~14,000 flows in 5 seconds.
ATTACK_MS_FOR = {"dos-hulk": 20_000}
# The SSH episode's first 60 labeled flows go to port 21 (FTP) 29 s before the real
# SSH traffic starts: a label carry-over from the earlier FTP attack by the same host.
# A 25 s lead keeps them out of the clip; they stay in the metrics.
LEAD_MS_FOR = {"ssh-brute": 25_000}
MAX_FLOWS_FOR = {"dos-hulk": 17_000}


def onset_slice(test: pd.DataFrame, sid: str, dataset: str, attack: str | None) -> pd.DataFrame:
    g = test[test.dataset == dataset]
    if attack is None:
        # UNSW: attacks run all session; use the Feb 18 held-out block.
        a0 = int(g[(g.Label == 1) & (pd.to_datetime(g.FLOW_START_MILLISECONDS, unit="ms").dt.day == 18)].FLOW_START_MILLISECONDS.min())
    else:
        # Onset = first flow of the attack to its main destination port.
        ga = g[g.Attack == attack]
        main_port = ga.L4_DST_PORT.mode().iloc[0]
        a0 = int(ga[ga.L4_DST_PORT == main_port].FLOW_START_MILLISECONDS.min())
    if sid in OFFSET_MS:
        s = a0 + OFFSET_MS[sid]
        e = s + LEAD_MS + ATTACK_MS
        lead_floor = s
    else:
        s, e = a0 - LEAD_MS_FOR.get(sid, LEAD_MS), a0 + ATTACK_MS_FOR.get(sid, ATTACK_MS)
        lead_floor = a0 - MIN_LEAD_MS
    ts = g.FLOW_START_MILLISECONDS
    sl = g[(ts >= s) & (ts < e)]
    # Too many flows (fast floods): trim the normal-traffic lead first, then the end.
    while len(sl) > MAX_FLOWS_FOR.get(sid, MAX_FLOWS):
        if s + 5_000 <= lead_floor:
            s += 5_000
        else:
            e -= 5_000
        sl = g[(ts >= s) & (ts < e)]
    gaps = np.diff(sl.FLOW_START_MILLISECONDS.to_numpy())
    assert gaps.max(initial=0) < 60_000, f"{attack}: slice crosses a test-block boundary"
    return sl


def columnar(sl: pd.DataFrame, ips: dict, attacks: dict) -> dict:
    def ip(v: str) -> int:
        return ips.setdefault(v, len(ips))

    def att(v: str) -> int:
        return attacks.setdefault(v, len(attacks))

    t0 = int(sl.FLOW_START_MILLISECONDS.iloc[0])
    x = sl[FEATURES].to_numpy(np.float64)
    return {
        "startMs": t0,
        "t": (sl.FLOW_START_MILLISECONDS.to_numpy() - t0).astype(int).tolist(),
        "x": [float(v) if not float(v).is_integer() else int(v) for v in x.ravel()],
        "y": sl.Label.astype(int).tolist(),
        "a": [att(v) for v in sl.Attack],
        "s": [ip(v) for v in sl.IPV4_SRC_ADDR],
        "d": [ip(v) for v in sl.IPV4_DST_ADDR],
        "p": sl.L4_DST_PORT.astype(int).tolist(),
        "proto": sl.PROTOCOL.astype(int).tolist(),
    }


def escalation_fixture(sl: pd.DataFrame, baseline: dict) -> list[int]:
    keys = node_keys_arrays(sl.L7_PROTO.to_numpy(), sl.TCP_FLAGS.to_numpy(), sl.FLOW_DURATION_MILLISECONDS.to_numpy())
    win = window_ids(sl.FLOW_START_MILLISECONDS.to_numpy(), PERC["windowMs"])
    esc = run_filter(keys, win, baseline, PERC["z"], PERC["alpha"], PERC["alphaFired"])
    return np.flatnonzero(esc).tolist()


def main() -> None:
    test = pd.read_parquet(os.path.join(OUT_DIR, "test.parquet"))
    test = test.sort_values(["dataset", "FLOW_START_MILLISECONDS"], kind="stable").reset_index(drop=True)
    baselines = json.load(open(os.path.join(OUT_DIR, "baselines.json")))
    ips: dict[str, int] = {}
    attacks: dict[str, int] = {"Benign": 0}
    out = {"features": FEATURES, "display": DISPLAY_COLUMNS, "percolation": PERC, "baselines": baselines, "scenarios": []}
    fixture = {}

    for sid, ds, attack, title, blurb in SCENARIOS:
        sl = onset_slice(test, sid, ds, attack)
        sc = {"id": sid, "dataset": ds, "attack": attack, "title": title, "blurb": blurb, **columnar(sl, ips, attacks)}
        out["scenarios"].append(sc)
        fixture[sid] = escalation_fixture(sl, baselines[ds])
        print(f"{sid}: {len(sl):,} flows, {int(sl.Label.sum()):,} attack flows, "
              f"{len(fixture[sid]):,} escalated, model recall on slice {(sl.proba[sl.Label == 1] >= 0.5).mean():.3f}")

    # Benign background for "inject an attack": a held-out CIC stretch with no attacks.
    cic = test[test.dataset == "CSE-CIC-IDS2018"]
    day = pd.to_datetime(cic.FLOW_START_MILLISECONDS, unit="ms").dt.normalize()
    attack_days = set(day[cic.Label == 1].unique())
    calm = cic[~day.isin(attack_days)]
    s0 = int(calm.FLOW_START_MILLISECONDS.iloc[len(calm) // 2])
    bg = calm[(calm.FLOW_START_MILLISECONDS >= s0) & (calm.FLOW_START_MILLISECONDS < s0 + 90_000)]
    assert bg.Label.sum() == 0
    out["background"] = {"dataset": "CSE-CIC-IDS2018", **columnar(bg, ips, attacks)}
    print(f"background: {len(bg):,} benign flows")

    out["ips"] = [k for k, _ in sorted(ips.items(), key=lambda kv: kv[1])]
    out["attacks"] = [k for k, _ in sorted(attacks.items(), key=lambda kv: kv[1])]
    with open(os.path.join(PUBLIC_DATA, "scenarios.json"), "w") as fh:
        json.dump(out, fh, separators=(",", ":"))

    # Sample CSV for the upload box: held-out flows of several kinds, NetFlow column names.
    rng = np.random.default_rng(7)
    parts = [test[test.Label == 0].sample(300, random_state=7)]
    for _, g in test[test.Label == 1].groupby(["dataset", "Attack"]):
        parts.append(g.sample(min(len(g), 15), random_state=7))
    sample = pd.concat(parts).sort_values("FLOW_START_MILLISECONDS")
    cols = ["FLOW_START_MILLISECONDS", *DISPLAY_COLUMNS, *FEATURES, "Label", "Attack"]
    sample[cols].to_csv(os.path.join(PUBLIC_DATA, "sample-flows.csv"), index=False)
    print(f"sample-flows.csv: {len(sample)} rows")

    os.makedirs(FIXTURES, exist_ok=True)
    idx = rng.choice(len(test), size=3000, replace=False)
    with open(os.path.join(FIXTURES, "model-parity.json"), "w") as fh:
        json.dump({"x": test.loc[idx, FEATURES].to_numpy(np.float64).tolist(), "proba": test.loc[idx, "proba"].astype(float).tolist()}, fh)
    with open(os.path.join(FIXTURES, "percolation-parity.json"), "w") as fh:
        json.dump(fixture, fh)


if __name__ == "__main__":
    main()
