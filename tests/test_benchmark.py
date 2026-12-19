import pytest

from cerbere_flow.benchmark import calculate_metrics


def test_metrics_calculate_precision_recall_and_error_rates() -> None:
    result = calculate_metrics(
        [True, True, False, False],
        [True, False, True, False],
    )
    assert result.true_positive == 1
    assert result.false_positive == 1
    assert result.false_negative == 1
    assert result.true_negative == 1
    assert result.precision == 0.5
    assert result.recall == 0.5
    assert result.false_positive_rate == 0.5
    assert result.false_negative_rate == 0.5


def test_metrics_report_undefined_denominators_as_none() -> None:
    result = calculate_metrics([False, False], [False, False])
    assert result.precision is None
    assert result.recall is None
    assert result.false_positive_rate == 0
    assert result.false_negative_rate is None


def test_metrics_reject_mismatched_or_empty_sets() -> None:
    with pytest.raises(ValueError):
        calculate_metrics([True], [])
    with pytest.raises(ValueError):
        calculate_metrics([], [])


def test_metrics_reject_non_boolean_labels() -> None:
    with pytest.raises(ValueError):
        calculate_metrics([1], [True])  # type: ignore[list-item]
