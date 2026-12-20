import math

import pytest

from flow_features.statistics import deltas, percentile, summarize


def test_empty_series_is_all_zeros_not_an_error():
    summary = summarize([])
    assert summary.count == 0 and summary.mean == 0.0 and summary.std == 0.0


def test_single_value_has_zero_spread():
    summary = summarize([7.0])
    assert summary.mean == 7.0
    assert summary.std == 0.0
    assert summary.minimum == summary.maximum == 7.0


def test_known_series():
    summary = summarize([2, 4, 4, 4, 5, 5, 7, 9])
    assert summary.mean == pytest.approx(5.0)
    assert summary.std == pytest.approx(2.0)   # population std, not sample
    assert summary.total == 40.0
    assert summary.minimum == 2.0 and summary.maximum == 9.0


def test_as_dict_prefixes_every_key():
    keys = summarize([1, 2]).as_dict("length").keys()
    assert all(key.startswith("length_") for key in keys)
    assert "length_mean" in keys


def test_percentile_endpoints():
    values = [1, 2, 3, 4, 5]
    assert percentile(values, 0.0) == 1.0
    assert percentile(values, 1.0) == 5.0


def test_percentile_interpolates():
    assert percentile([0, 10], 0.5) == pytest.approx(5.0)


def test_percentile_of_empty_series():
    assert percentile([], 0.5) == 0.0


def test_percentile_of_single_value():
    assert percentile([42], 0.9) == 42.0


def test_percentile_rejects_out_of_range_fraction():
    with pytest.raises(ValueError, match=r"\[0, 1\]"):
        percentile([1, 2], 1.5)


def test_deltas_length_is_one_less():
    assert deltas([1.0, 2.5, 4.0]) == pytest.approx([1.5, 1.5])


def test_single_timestamp_has_no_gaps():
    assert deltas([1.0]) == []
