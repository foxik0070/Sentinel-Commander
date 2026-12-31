"""Trends of sensors are judged against the sensor's own usual values, so a room that heats up is reported too."""
import numpy as np
import pytest

from sentinel import analytics


def verdict(monkeypatch, usual, end, category=analytics.CAT_SENSOR, name="TEMP_room", base=200):
    rng = np.random.default_rng(1)
    flat = usual + rng.normal(0, abs(usual) * 0.01, base)
    values = list(flat) + list(np.linspace(usual, end, 12))
    monkeypatch.setattr(analytics.state, "get_metric_history", lambda metric, limit=288: values[-limit:])
    return analytics.analyze_trend(name, values[-1], category)


@pytest.mark.parametrize("usual,end", [(22, 32), (20.9, 15), (17, 21.5), (300, 400), (5, 40)])
def test_a_steady_change_is_reported(monkeypatch, usual, end):
    status, text = verdict(monkeypatch, usual, end)
    assert status == "WARNING" and text.startswith("Trend detected (R²="), (status, text)


@pytest.mark.parametrize("usual,end", [(22, 23.5), (20.9, 20.5), (300, 330), (0.5, 2)])
def test_ordinary_variation_is_not(monkeypatch, usual, end):
    assert verdict(monkeypatch, usual, end) == ("OK", None)


def test_too_little_history_says_nothing(monkeypatch):
    assert verdict(monkeypatch, 22, 32, base=20) == ("OK", None)


def test_the_way_back_to_normal_is_not_reported(monkeypatch):
    values = [22.0, 22.2] * 90 + [40.0] * 6 + list(np.linspace(40, 28, 12))
    monkeypatch.setattr(analytics.state, "get_metric_history", lambda metric, limit=288: values)
    assert analytics.analyze_trend("TEMP_room", values[-1], analytics.CAT_SENSOR) == ("OK", None)


def test_a_daily_cycle_is_not_reported(monkeypatch):
    day = 24 + 5 * np.sin(np.linspace(0, 2 * np.pi, 288))
    for turn in range(0, 288, 6):
        values = list(np.roll(day, turn))
        monkeypatch.setattr(analytics.state, "get_metric_history", lambda metric, limit=288, v=values: v)
        assert analytics.analyze_trend("TEMP_hall", values[-1], analytics.CAT_SENSOR)[0] == "OK"


def test_other_metrics_keep_their_rule(monkeypatch):
    assert verdict(monkeypatch, 22, 32, category="web-1", name="web-1.load") == ("OK", None)
