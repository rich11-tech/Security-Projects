"""Train an Isolation Forest on window features and compare it with a rule baseline."""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
from sklearn.preprocessing import StandardScaler

from features import FEATURE_COLS, build_features


def rule_baseline(feats: pd.DataFrame, fail_threshold: int = 10, user_threshold: int = 10):
    """The thing a sysadmin would write first: too many failures or too many accounts."""
    return ((feats["n_failures"] >= fail_threshold)
            | (feats["n_unique_users"] >= user_threshold)).astype(int)


def takeover_rule(feats: pd.DataFrame):
    """Successful login from an unusual country, mostly off-hours (account takeover)."""
    return ((feats["n_success_foreign"] >= 1) & (feats["off_hours_ratio"] > 0.5)).astype(int)


def isolation_forest(feats: pd.DataFrame, contamination: float = 0.01, seed: int = 0):
    X = StandardScaler().fit_transform(feats[FEATURE_COLS])
    model = IsolationForest(n_estimators=300, contamination=contamination,
                            random_state=seed).fit(X)
    score = -model.score_samples(X)           # higher = more anomalous
    pred = (model.predict(X) == -1).astype(int)
    return pred, score


def report(name: str, y_true, y_pred, score=None) -> dict:
    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, average="binary",
                                                 zero_division=0)
    row = {"method": name, "precision": p, "recall": r, "f1": f,
           "flagged": int(y_pred.sum())}
    if score is not None:
        row["roc_auc"] = roc_auc_score(y_true, score)
    return row

def recommend_action(row):
    """Suggest what an analyst should do first."""
    if row["n_success_foreign"] >= 1:
        return "1 URGENT: possible break-in, secure account"
    if row["n_failures"] >= 10:
        return "2 BLOCK: block IP address and check targeted accounts"
    return "3 REVIEW: unusual, may be a false alarm"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/auth_logs.csv")
    ap.add_argument("--contamination", type=float, default=0.01)
    ap.add_argument("--top", type=int, default=15, help="rows of top alerts to print")
    ap.add_argument("--alerts-out", default="data/alerts.csv")
    a = ap.parse_args()

    events = pd.read_csv(a.data)
    feats = build_features(events)
    print(f"{len(events):,} events -> {len(feats):,} (ip, 10-min) windows, "
          f"{int(feats['label'].sum())} contain an attack\n")

    y = feats["label"].values
    rules = rule_baseline(feats)
    iso_pred, iso_score = isolation_forest(feats, a.contamination)

    hybrid = ((iso_pred == 1) | (takeover_rule(feats).values == 1)).astype(int)
    table = pd.DataFrame([
        report("rule baseline (fail>=10 or users>=10)", y, rules.values),
        report("isolation forest", y, iso_pred, iso_score),
        report("hybrid: forest OR takeover rule", y, hybrid),
    ])
    print(table.to_string(index=False, float_format=lambda v: f"{v:0.3f}"))

    feats["anomaly_score"] = iso_score
    feats["flagged"] = iso_pred
    alerts = feats.sort_values("anomaly_score", ascending=False)
    Path(a.alerts_out).parent.mkdir(parents=True, exist_ok=True)
    alerts.to_csv(a.alerts_out, index=False)
    print(f"\nTop {a.top} alerts (full ranking saved to {a.alerts_out}):")
    cols = ["src_ip", "window", *FEATURE_COLS, "anomaly_score", "label"]
    print(alerts[cols].head(a.top).to_string(index=False,
                                             float_format=lambda v: f"{v:0.2f}"))

    feats["flagged"] = hybrid
    flagged = feats[feats["flagged"] == 1].copy()
    flagged["action"] = flagged.apply(recommend_action, axis=1)
    flagged = flagged.sort_values("action")
    flagged.to_csv("data/actions.csv", index=False)
    print("\nRecommended actions:")
    print(flagged[["src_ip", "window", "action"]].to_string(index=False))
    missed = feats[(feats["label"] == 1) & (feats["flagged"] == 0)]
    print(f"\nMissed attack windows (hybrid): {len(missed)}")
    if len(missed):
        print(missed[["src_ip", "window", *FEATURE_COLS]].head(10)
              .to_string(index=False, float_format=lambda v: f"{v:0.2f}"))


if __name__ == "__main__":
    main()
