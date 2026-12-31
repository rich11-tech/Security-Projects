"""Train and compare classifiers on a CSV with columns: url, label (1 = phishing)."""
from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (confusion_matrix, precision_recall_fscore_support,
                             roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import FEATURE_NAMES, extract, host_of


def split_by_host(df: pd.DataFrame, test_size: float = 0.2, seed: int = 0):
    """Split so that no website appears in both train and test (prevents leakage)."""
    groups = df["url"].map(host_of)
    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    train_idx, test_idx = next(gss.split(df, df["label"], groups))
    return df.iloc[train_idx], df.iloc[test_idx]


def evaluate(name, model, X_te, y_te) -> dict:
    pred = model.predict(X_te)
    proba = model.predict_proba(X_te)[:, 1] if hasattr(model, "predict_proba") else pred
    p, r, f, _ = precision_recall_fscore_support(y_te, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_te, pred, labels=[0, 1]).ravel()
    return {"model": name, "precision": p, "recall": r, "f1": f,
            "roc_auc": roc_auc_score(y_te, proba), "false_pos": fp, "false_neg": fn}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/urls_sample.csv")
    ap.add_argument("--model-out", default="models/phish_rf.joblib")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()

    df = pd.read_csv(a.data).dropna(subset=["url", "label"]).drop_duplicates("url")
    df["label"] = df["label"].astype(int)
    train, test = split_by_host(df, seed=a.seed)
    print(f"{len(df):,} unique URLs | train {len(train):,} / test {len(test):,} "
          f"(split by host) | phishing share {df.label.mean():.1%}\n")

    X_tr, y_tr = extract(train["url"]), train["label"].values
    X_te, y_te = extract(test["url"]), test["label"].values

    models = {
        "majority-class baseline": DummyClassifier(strategy="most_frequent"),
        "logistic regression": make_pipeline(StandardScaler(),
                                              LogisticRegression(max_iter=1000)),
        "random forest": RandomForestClassifier(n_estimators=300, random_state=a.seed,
                                                class_weight="balanced", n_jobs=-1),
    }
    rows = []
    for name, m in models.items():
        m.fit(X_tr, y_tr)
        rows.append(evaluate(name, m, X_te, y_te))
    print(pd.DataFrame(rows).to_string(index=False, float_format=lambda v: f"{v:0.3f}"))

    rf = models["random forest"]
    imp = pd.Series(rf.feature_importances_, index=FEATURE_NAMES).sort_values(ascending=False)
    print("\nTop random-forest features:")
    print(imp.head(8).to_string(float_format=lambda v: f"{v:0.3f}"))

    # Show what the best model gets wrong; error analysis is where the learning is.
    pred = rf.predict(X_te)
    wrong = test.assign(pred=pred)[pred != y_te]
    print(f"\nExamples of mistakes ({len(wrong)} total):")
    print(wrong.head(8).to_string(index=False))

    Path(a.model_out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, a.model_out)
    print(f"\nsaved random forest to {a.model_out}")


if __name__ == "__main__":
    main()
