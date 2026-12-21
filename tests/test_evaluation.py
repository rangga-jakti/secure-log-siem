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
    assert forest["recall"] == 1.0
    assert 0.8 <= forest["precision"] <= 0.9
    assert forest["false_positive_rate"] < 0.05
    # The simple rule baseline wins on this synthetic set because attacker
    # port counts are separable by construction; the test pins that honest
    # result instead of hiding it.
    assert result["rule_baseline"]["precision"] == 1.0
