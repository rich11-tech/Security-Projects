import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from features import FEATURE_COLS, build_features  # noqa: E402
from generate_logs import generate  # noqa: E402
from detect import isolation_forest, rule_baseline, takeover_rule  # noqa: E402


def _events():
    return pd.DataFrame({
        "timestamp": ["2026-01-05 03:01:00", "2026-01-05 03:02:00", "2026-01-05 03:03:00"],
        "user": ["a", "b", "c"],
        "src_ip": ["1.1.1.1"] * 3,
        "country": ["RU", "RU", "GB"],
        "success": [0, 0, 1],
        "is_attack": [1, 1, 0],
    })


def test_window_aggregation():
    f = build_features(_events())
    assert len(f) == 1
    row = f.iloc[0]
    assert row.n_events == 3
    assert row.n_failures == 2
    assert row.n_unique_users == 3
    assert row.n_unique_countries == 2
    assert row.off_hours_ratio == 1.0
    assert row.label == 1
    assert abs(row.failure_ratio - 2 / 3) < 1e-9


def test_generator_is_reproducible():
    a, b = generate(20, 3, seed=1), generate(20, 3, seed=1)
    assert a.equals(b)
    assert a.is_attack.sum() > 0


def test_pipeline_beats_chance():
    feats = build_features(generate(60, 7, seed=3))
    _, score = isolation_forest(feats, contamination=0.02)
    from sklearn.metrics import roc_auc_score
    assert roc_auc_score(feats["label"], score) > 0.8
    assert set(FEATURE_COLS) <= set(feats.columns)
    assert rule_baseline(feats).sum() > 0


def test_takeover_rule_catches_offhours_foreign_success():
    feats = build_features(generate(60, 7, seed=3))
    flagged = takeover_rule(feats)
    odd = feats[(feats["n_events"] == 1) & (feats["label"] == 1)]
    assert len(odd) > 0 and flagged[odd.index].all()
    # and it should not fire on windows with no attack at all
    assert flagged[feats["label"] == 0].sum() == 0
