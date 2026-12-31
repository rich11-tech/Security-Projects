"""Turn raw auth events into per-(source IP, 10-minute window) features."""
from __future__ import annotations

import pandas as pd

WINDOW = "10min"
OFF_HOURS = set(range(0, 6))  # 00:00-05:59

FEATURE_COLS = [
    "n_events",
    "n_failures",
    "failure_ratio",
    "n_unique_users",
    "n_unique_countries",
    "off_hours_ratio",
    "foreign_ratio",
    "n_success_foreign",
]


def build_features(df: pd.DataFrame, window: str = WINDOW) -> pd.DataFrame:
    """Aggregate events into one row per (src_ip, time window).

    Expects columns: timestamp, user, src_ip, country, success.
    If `is_attack` exists, a window is labelled 1 when it contains any attack
    event (used only for evaluation, never for fitting).
    """
    d = df.copy()
    d["timestamp"] = pd.to_datetime(d["timestamp"])
    d["window"] = d["timestamp"].dt.floor(window)
    d["failure"] = 1 - d["success"].astype(int)
    d["off_hours"] = d["timestamp"].dt.hour.isin(OFF_HOURS).astype(int)

    # A user's "normal" country is the one they log in from most often.
    modal = d.groupby("user")["country"].agg(lambda s: s.mode().iat[0])
    d["foreign"] = (d["country"] != d["user"].map(modal)).astype(int)
    # A *successful* login from an unusual country is the account-takeover signal
    # that failure counts alone cannot see.
    d["success_foreign"] = d["foreign"] * d["success"].astype(int)

    g = d.groupby(["src_ip", "window"])
    out = pd.DataFrame({
        "n_events": g.size(),
        "n_failures": g["failure"].sum(),
        "n_unique_users": g["user"].nunique(),
        "n_unique_countries": g["country"].nunique(),
        "off_hours_ratio": g["off_hours"].mean(),
        "foreign_ratio": g["foreign"].mean(),
        "n_success_foreign": g["success_foreign"].sum(),
    })
    out["failure_ratio"] = out["n_failures"] / out["n_events"]
    if "is_attack" in d:
        out["label"] = g["is_attack"].max()
    return out.reset_index()
