"""
Honest, repeatable evaluation of the IsolationForest anomaly layer.

The dataset is synthetic and labeled by construction: normal sources have
modest event counts, few distinct ports, and low failed-login ratios;
attacker sources scan many ports and fail most logins. That makes the
numbers a sanity check on the pipeline (features -> model -> metrics),
not a claim about real-world detection rates. The generator is seeded,
the train/test split is fixed, and anyone can rerun
scripts/evaluate_anomaly.py to reproduce the exact table in the README.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from app.detection.params import ANOMALY_CONTAMINATION

FEATURES = [
    "event_count",
    "distinct_event_types",
    "distinct_ports",
    "failed_login_ratio",
]


def generate_dataset(
    n_normal: int = 400, n_attacker: int = 40, seed: int = 42
) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    normal = pd.DataFrame(
        {
            "event_count": rng.poisson(40, n_normal) + 5,
            "distinct_event_types": rng.integers(1, 5, n_normal),
            "distinct_ports": rng.integers(1, 6, n_normal),
            "failed_login_ratio": rng.beta(1, 20, n_normal),
            "label": 0,
        }
    )
    attacker = pd.DataFrame(
        {
            "event_count": rng.poisson(300, n_attacker) + 50,
            "distinct_event_types": rng.integers(2, 7, n_attacker),
            "distinct_ports": rng.integers(20, 120, n_attacker),
            "failed_login_ratio": rng.beta(8, 2, n_attacker),
            "label": 1,
        }
    )
    return (
        pd.concat([normal, attacker], ignore_index=True)
        .sample(frac=1, random_state=seed)
        .reset_index(drop=True)
    )


def evaluate(seed: int = 42) -> dict:
    """Train on 70%, test on 30%, return precision/recall/FPR for both the
    IsolationForest and a simple rule baseline (distinct_ports >= 20)."""
    df = generate_dataset(seed=seed)
    split = int(len(df) * 0.7)
    train, test = df.iloc[:split], df.iloc[split:]

    # Same contamination the live detector ships with (params.py), so this
    # table measures the detector that actually runs, not a tuned variant.
    model = IsolationForest(
        n_estimators=100, contamination=ANOMALY_CONTAMINATION, random_state=42
    )
    model.fit(train[FEATURES].values)
    predicted = (model.predict(test[FEATURES].values) == -1).astype(int)

    baseline = (test["distinct_ports"] >= 20).astype(int).values
    return {
        "train_size": len(train),
        "test_size": len(test),
        "test_attackers": int(test["label"].sum()),
        "isolation_forest": _metrics(test["label"].values, predicted),
        "rule_baseline": _metrics(test["label"].values, baseline),
    }


def _metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
    }
