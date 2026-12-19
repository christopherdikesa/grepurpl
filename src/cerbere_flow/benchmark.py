"""Small, explicit benchmark metrics for labelled rule fixtures."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ConfusionMetrics:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None


def calculate_metrics(
    expected: tuple[bool, ...] | list[bool],
    observed: tuple[bool, ...] | list[bool],
) -> ConfusionMetrics:
    """Calculate binary detection metrics; None means denominator is zero."""
    if len(expected) != len(observed):
        raise ValueError("Expected and observed labels must have equal length")
    if not expected:
        raise ValueError("Benchmark set cannot be empty")
    if any(type(value) is not bool for value in (*expected, *observed)):
        raise ValueError("Benchmark labels must be booleans")

    tp = sum(actual and predicted for actual, predicted in zip(expected, observed, strict=True))
    fp = sum(not actual and predicted for actual, predicted in zip(expected, observed, strict=True))
    fn = sum(actual and not predicted for actual, predicted in zip(expected, observed, strict=True))
    tn = sum(
        not actual and not predicted
        for actual, predicted in zip(expected, observed, strict=True)
    )
    positives = tp + fn
    negatives = fp + tn
    predicted_positive = tp + fp
    return ConfusionMetrics(
        true_positive=tp,
        false_positive=fp,
        false_negative=fn,
        true_negative=tn,
        precision=tp / predicted_positive if predicted_positive else None,
        recall=tp / positives if positives else None,
        false_positive_rate=fp / negatives if negatives else None,
        false_negative_rate=fn / positives if positives else None,
    )
