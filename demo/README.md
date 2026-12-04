# GuardianGaze demo

**Live demo: <https://vedant9527.github.io/Guardian-Gaze/>**

A live, static-site rebuild of **GuardianGaze**, a flow-based network intrusion detector (B.E. mini project, University of
Mumbai, 2024–25). Real network traffic the model never trained on is replayed in the browser. A percolation-style spike filter
and a gradient-boosted tree classifier run on it live. No server and no API keys.

- **Watch the demo** (starts on load): eight held-out clips: attack onsets (SSH and FTP password guessing, DoS Hulk, DDoS LOIC,
  Slowloris, botnet traffic, a second network with mixed attacks) and one hard case the model mostly misses
  (infiltration). The classifier scores every flow live and the
  page compares its decisions against the dataset labels.
- **Try it yourself**: inject a real attack into normal traffic, edit the 10 features of a single flow and re-score it, or
  upload a NetFlow CSV (a sample is included).
- **Results & limits**: held-out accuracy, per-attack recall, what the percolation filter does and doesn't do, and what
  the model can't do. Every number on the page is read from `public/data/metrics.json`, written by `training/train.py`.

## Results on held-out traffic

Measured on 12.7 million flows from time blocks the model never trained on (`public/data/metrics.json`):

| Dataset | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| NF-CSE-CIC-IDS2018-v3 (11.4M flows) | 98.8% | 98.8% | 93.8% | 96.2% | 0.23% |
| NF-UNSW-NB15-v3 (1.26M flows) | 99.9% | 99.8% | 99.0% | 99.4% | 0.02% |

- **Weak spots:** infiltration (28% recall), web brute force (16%), SQL injection (11%) and XSS (2%). These attacks look
  like ordinary web or internal traffic at the flow level. The page lists them.
- **Source port:** dropping `L4_SRC_PORT` leaves F1 almost unchanged (96.4% CIC, 99.2% UNSW), so the model isn't leaning
  on a port artefact.
- **Held-out means unseen time windows**, not unseen attackers: the same lab machines and tools appear in training, so
  these numbers measure new traffic from known attacks.
- **Percolation filter (classifier work saved vs attacks lost):** with the 2024 settings it skipped 70% of CIC traffic
  but also 82% of attack flows, so classifying only what it passes would cut recall to 16%. The retuned filter skips
  31.6% of CIC traffic and lets 4.1% of attack flows slip past (recall 93.8% → 91.7%). On UNSW it skips 12.6% of traffic
  but lets 14.0% of attack flows slip past (86% of attack flows passed vs 87% of normal; recall 99.0% → 85.0%), so there
  it is no better than skipping at random. The demo therefore scores every flow and shows what the filter would skip.

## How it works

```
NetFlow records ──► percolation filter (5 s windows) ──► would-escalate flags   (shown, measured)
               └──► XGBoost classifier (every flow) ──► alerts                 (compared with labels)
```

1. **Features**: the same 10 NetFlow features the original notebooks selected (`training/common.py`).
2. **Classifier**: XGBoost, 150 trees of depth 6, trained on a sample of the training time blocks of NF-CSE-CIC-IDS2018-v3
   and NF-UNSW-NB15-v3. It is exported to a compact JSON tree format and evaluated by `src/lib/model.ts` (about 100 lines,
   no runtime dependency). `tests/model.test.ts` checks it against XGBoost's own probabilities on 3,000 held-out flows
   (max difference below 1e-5, no decision flips).
3. **Percolation filter** (`src/lib/percolation.ts`, Python twin in `training/percolation.py`): every value of
   L7_PROTO, TCP_FLAGS and a flow-duration bucket is a node. Per 5 s window, a node fires when its count exceeds
   mean + z·std (a Poisson floor on std; the baseline is learned from normal training traffic and updated by an
   exponential moving average on quiet windows; a node's statistics are frozen while it fires, so a node that keeps
   spiking keeps being passed on). Flows on a fired node would be sent to the classifier. `tests/parity.test.ts` checks that the
   TypeScript and Python versions escalate exactly the same flows in every demo clip.
4. **Held-out split** (`training/split.py`): the test set is the onset of every attack episode (2 minutes before it
   starts through its first 30%) plus the last 30% of each capture day, with a 1-minute purge buffer on both sides. The
   demo clips are cut only from these blocks.

### Changes from the 2024 design (and why)

- The model is evaluated on separate time blocks. The 2024 notebooks evaluated on rows that included the training sample.
- The 2024 percolation detector updated every node's threshold at the same rate (alpha 0.2, z 1.645). On the training
  blocks that version passed attack flows *less* often than normal ones, because a sustained attack quickly raised
  its own threshold. The shipped setting freezes a node's statistics while it is firing and uses z = 2.326. It was chosen
  on training blocks only (`training/tune_percolation.py`, rule fixed in advance: pass ≥ 90% of attack flows on both
  networks, then pass the least traffic). The page reports test results for both settings.
- The classifier scores every flow and the filter's decisions are shown alongside. With the measured filter, classifying
  only escalated flows would lose attacks, so the page shows that trade-off instead of hiding it.
- Dropped: the Gemini "attack explainer" (needs an API key and isn't part of the detection) and live packet capture (a
  browser can't capture packets, and per-packet features don't match flow features).

## Run it

```bash
npm install
npm run dev          # http://localhost:5173
npm test             # unit + parity tests
npm run lint
npm run build        # static site in dist/ (relative paths: works from any subpath)
```

## Rebuild the model and data

The raw datasets are **not** in this repository (about 4.8 GB of CSV). Download them from UQ (Open Access, no login):

- NF-UNSW-NB15-v3 (111 MB zip): <https://rdm.uq.edu.au/files/abd2f5d8-e268-4ff0-84fb-f2f7b3ca3e8f>
- NF-CSE-CIC-IDS2018-v3 (780 MB zip): <https://rdm.uq.edu.au/files/4ac221b1-6bd6-42b1-bdf7-03f4fc7efb22>

Unzip both anywhere under `data-raw/` (gitignored). The scripts look for `NF-CICIDS2018-v3.csv` and
`NF-UNSW-NB15-v3.csv`. The pinned packages need **Python 3.11** (no wheels for 3.12+ at these versions):

```bash
python3.11 -m venv training/.venv && source training/.venv/bin/activate
pip install -r training/requirements.txt
cd training
python3 prepare.py             # CSV -> slim Parquet in training/out/ (~2 min)
python3 tune_percolation.py    # optional: filter settings grid on training blocks (~5 min)
python3 train.py               # train, evaluate, write public/data/model.json + metrics.json (~6 min)
python3 export_demo.py         # demo clips, sample CSV, test fixtures
cd .. && npm test
```

`training/out/` (Parquet files, held-out flows, logs) and `data-raw/` are gitignored and never deployed.

## Deploy

Live at <https://vedant9527.github.io/Guardian-Gaze/>. The workflow at the repository root
(`.github/workflows/pages.yml`) runs in this `demo/` folder: it lints, tests, builds and publishes `demo/dist/` to GitHub
Pages on every push to `main` that touches `demo/`. Asset paths are relative, so no base-path setting is needed.

## Licenses

Code: MIT (`LICENSE`). Data: University of Queensland NetFlow v3 datasets, "Permitted Re-Use with Commercial Use
Restriction". Full credits and citations are in `LICENSES.md`.
