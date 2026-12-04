# GuardianGaze: Anomaly-Based Network Intrusion Detection System

> **Live demo (2026 rebuild): <https://vedant9527.github.io/Guardian-Gaze/>**
> Real held-out network traffic replayed in the browser: a percolation-style spike filter picks which flows to inspect,
> an XGBoost classifier checks them, and the page shows the work saved and what slips past, with measured results and
> limits. Source and licences in [`demo/`](demo/). Everything else in this repository is the original 2024 project.

GuardianGaze is an anomaly-based NIDS that uses a novel approach combining percolation theory inspired thresholding with machine learning classifiers to reduce the amount of traffic that requires deep analysis. The goal is to keep detection accurate while lowering computational burden on high‑throughput networks.

What’s In This Repo
- `guitest5.py`: Prototype GUI with packet capture and a `PercolationAnomalyDetector` class.
- `PTL_models.ipynb`, `PTL_models_final.ipynb`: Model exploration and training notebooks.
- `*_model.pkl` / `*_model.joblib`: Trained model artifacts (RF, Extra Trees, Naive Bayes, XGBoost, ensemble).
- `subset_50000.csv`: Sample dataset slice for quick experiments.

Method Overview
1. Capture packets with `scapy`.
2. Apply percolation-style thresholds to focus on higher‑risk traffic.
3. Run ML models on the filtered packets to classify anomalies.

Percolation Thresholding
The percolation threshold logic is implemented in `guitest5.py` as `PercolationAnomalyDetector`. The report describes adaptive thresholds based on historical statistics and moving averages to keep the system responsive to changing traffic patterns.

Results (From Project Report)
See `RESULTS.md` for the summarized tables of detection time and accuracy comparisons (percolation vs. no percolation) and overall evaluation metrics.

Quick Demo (GUI Prototype)
```
python guitest5.py
```
Notes:
- Packet capture uses `scapy` and requires appropriate permissions.
- The interface name in `guitest5.py` is currently set to `\\Device\\NPF_Loopback` (Windows). Update this for your system.
- The GUI is a prototype and may require minor wiring to connect the percolation thresholds directly into the live capture pipeline.

Dataset

The report uses NF‑UQ‑NIDS‑v2. The notebooks refer to a local path; you may need to update paths to your environment.

`subset_50000.csv` is a slice of NF‑UQ‑NIDS‑v2 by M. Sarhan, S. Layeghy and M. Portmann (University of Queensland), released
for research use with citation: Sarhan, Layeghy and Portmann, *Towards a Standard Feature Set for Network Intrusion
Detection System Datasets*, Mobile Networks and Applications (2022), doi:10.1007/s11036-021-01843-0.

