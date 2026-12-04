"""Exact classification metrics (Precision, Recall, F1, False-Positive Rate) for Rule G."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Sequence


@dataclass(frozen=True, slots=True)
class ClassificationMetrics:
    """Held-out evaluation report including mandatory precision, recall, F1, and FPR."""

    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    accuracy: float
    threshold: float

    def to_dict(self) -> dict[str, float | int]:
        return asdict(self)


def compute_classification_metrics(
    y_true: Sequence[int],
    y_probs: Sequence[float],
    *,
    threshold: float = 0.5,
) -> ClassificationMetrics:
    """Compute precision, recall, F1, and false-positive rate (FP / (FP + TN))."""
    if len(y_true) != len(y_probs):
        raise ValueError("y_true and y_probs must have identical lengths.")
    if not y_true:
        raise ValueError("Cannot compute classification metrics on an empty dataset.")

    tp = fp = tn = fn = 0
    for truth, prob in zip(y_true, y_probs):
        actual = 1 if int(truth) == 1 else 0
        pred = 1 if float(prob) >= threshold else 0
        if actual == 1 and pred == 1:
            tp += 1
        elif actual == 0 and pred == 1:
            fp += 1
        elif actual == 0 and pred == 0:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / len(y_true)

    return ClassificationMetrics(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        accuracy=round(accuracy, 4),
        threshold=round(float(threshold), 4),
    )
