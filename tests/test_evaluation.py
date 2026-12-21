"""The anomaly evaluation is seeded and reproducible; these bounds are the
measured values from scripts/evaluate_anomaly.py, not aspirations."""
from app.detection.evaluation import evaluate, generate_dataset


def test_dataset_is_labeled_and_seeded():
    df = generate_dataset()
    assert len(df) == 440
    assert df["label"].sum() == 40
    assert generate_dataset().equals(df)


def test_evaluation_metrics_are_reproducible():
    result = evaluate()
    assert result["train_size"] == 308
    assert result["test_size"] == 132
    forest = result["isolation_forest"]
    # Measured with the shipped contamination (params.py), the same value
    # the live detector uses. On this separable synthetic set both models
    # score perfectly, which says the pipeline works, not that either
    # would score this way on real traffic.
    assert forest["recall"] == 1.0
    assert forest["precision"] == 1.0
    assert forest["false_positive_rate"] == 0.0
    assert result["rule_baseline"]["precision"] == 1.0
