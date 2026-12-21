"""
Reproduce the anomaly-detection evaluation table from the README.

Usage: python scripts/evaluate_anomaly.py
The dataset is synthetic and seeded; see app/detection/evaluation.py for
exactly how it is generated and what the numbers do and do not mean.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.detection.evaluation import evaluate


def main():
    result = evaluate()
    print(
        f"Synthetic dataset: train={result['train_size']} "
        f"test={result['test_size']} attackers_in_test={result['test_attackers']}"
    )
    print(f"{'model':<18} {'precision':>9} {'recall':>7} {'FPR':>7}  TP/FP/FN/TN")
    for name, key in [
        ("IsolationForest", "isolation_forest"),
        ("Rule baseline", "rule_baseline"),
    ]:
        m = result[key]
        print(
            f"{name:<18} {m['precision']:>9.3f} {m['recall']:>7.3f} "
            f"{m['false_positive_rate']:>7.3f}  "
            f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}"
        )


if __name__ == "__main__":
    main()
