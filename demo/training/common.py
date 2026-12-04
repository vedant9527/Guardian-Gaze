"""Shared constants for the training scripts."""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_DIR = os.path.join(ROOT, "data-raw")
OUT_DIR = os.path.join(ROOT, "training", "out")
PUBLIC_DATA = os.path.join(ROOT, "public", "data")

# The 10 NetFlow features the original GuardianGaze notebooks selected
# (PTL_models_final.ipynb, cell 1). Order matters: the browser uses the same order.
ORIGINAL_FEATURES = [
    "L7_PROTO",
    "FLOW_DURATION_MILLISECONDS",
    "MIN_IP_PKT_LEN",
    "SERVER_TCP_FLAGS",
    "L4_SRC_PORT",
    "MAX_IP_PKT_LEN",
    "CLIENT_TCP_FLAGS",
    "TCP_FLAGS",
    "TCP_WIN_MAX_OUT",
    "RETRANSMITTED_OUT_PKTS",
]
FEATURES = ORIGINAL_FEATURES

# Shown in the demo's flow table only; never used by the model.
DISPLAY_COLUMNS = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_DST_PORT", "PROTOCOL"]
