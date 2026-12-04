# Licenses and credits

Everything the deployed site contains, and where it came from.

## Code

The 2026 demo code (`src/`, `tests/*.ts`, `training/*.py`, configs) is released under the MIT License (see `LICENSE`).
The MIT licence does not cover the data files listed below, nor any 2024 GuardianGaze files by the original team.
It is a 2026 rewrite. No code from the 2024 GuardianGaze repository is reused. The original 10-feature list and the
percolation-threshold idea come from that project (see the team credit below).

## Data shipped in `public/data/` and `tests/fixtures/`

| File | What it is | Source | Terms |
|---|---|---|---|
| `scenarios.json` | Held-out NetFlow records (8 replay clips plus a 90 s normal-traffic stream), percolation baselines (per-node count statistics of normal training traffic) | NF-CSE-CIC-IDS2018-v3 and NF-UNSW-NB15-v3, University of Queensland | UQ "Permitted Re-Use with Commercial Use Restriction" |
| `sample-flows.csv` | A small held-out sample in NetFlow column format, for the upload box | same | same |
| `model.json` | XGBoost model trained on the training time blocks of those datasets | trained for this demo by `training/train.py` | derived from the datasets above; shared non-commercially |
| `metrics.json` | Evaluation numbers | computed by `training/train.py` | – |
| `tests/fixtures/*.json` | 3,000 held-out flows (10 features) for the model parity test, and per-clip escalation decisions | same datasets, written by `training/export_demo.py` | UQ "Permitted Re-Use with Commercial Use Restriction" |

**Dataset licence.** Both v3 datasets are published Open Access by UQ under "Permitted Re-Use with Commercial Use Restriction"
(see the rights statement on the eSpace records below). The dataset pages state: academic research use is
granted after citing the papers below, and commercial use must be agreed with the authors. This site is non-commercial and ships
only a small held-out excerpt plus a trained model. **Non-commercial use only** for these data files and the model. Anyone reusing the data should download it from UQ, not from this repository.

The IP addresses in the excerpt are lab testbed hosts (UNSW Canberra and the CIC-IDS2018 AWS testbed) and the public servers they contacted, exactly as published in the datasets. They do not identify end users.

- NF-UNSW-NB15-v3: <https://rdm.uq.edu.au/files/abd2f5d8-e268-4ff0-84fb-f2f7b3ca3e8f>, record and licence: <https://espace.library.uq.edu.au/view/UQ:6e0eda1>
- NF-CSE-CIC-IDS2018-v3: <https://rdm.uq.edu.au/files/4ac221b1-6bd6-42b1-bdf7-03f4fc7efb22>, record and licence: <https://espace.library.uq.edu.au/view/UQ:ece9b83>

**Required citations**

- M. Luay, S. Layeghy, S. Hosseininoorbin, M. Sarhan, N. Moustafa, M. Portmann. *Temporal Analysis of NetFlow Datasets for
  Network Intrusion Detection Systems.* arXiv:2503.04404, 2025.
- M. Sarhan, S. Layeghy, M. Portmann. *Towards a Standard Feature Set for Network Intrusion Detection System Datasets.*
  Mobile Networks and Applications, 2022. doi:10.1007/s11036-021-01843-0

**Underlying captures** (the NetFlow datasets are derived from these):

- CSE-CIC-IDS2018, Communications Security Establishment and Canadian Institute for Cybersecurity. I. Sharafaldin,
  A. Habibi Lashkari, A. A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic
  Characterization*, ICISSP 2018.
- UNSW-NB15, UNSW Canberra. N. Moustafa, J. Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection
  systems*, MilCIS 2015.

## Software

| Package | Use | License |
|---|---|---|
| XGBoost | training | Apache-2.0 |
| scikit-learn, pandas, NumPy, PyArrow | training and evaluation | BSD-3-Clause / BSD-3-Clause / BSD-3-Clause / Apache-2.0 |
| Vite | build | MIT |
| TypeScript | build | Apache-2.0 |
| Vitest, ESLint, typescript-eslint | tests and lint | MIT |

The deployed page loads no third-party scripts. The tree-ensemble evaluator, filter and charts are this repository's own
code. No images, fonts, audio or video are shipped (system fonts only; the logo is an inline SVG drawn for this site).

## Original project

GuardianGaze: Anomaly-Based Network Intrusion Detection System, a B.E. Computer Engineering (Semester VII) mini project at the
University of Mumbai, 2024–25, by Max Gonsalves, Vedant Chawardol, Saville D'silva and Ivan Dsouza, under the guidance of
Dr. Vijay Shelake. The 2024 files live in the parent folder of this repository and are not covered by this folder's MIT
licence.
