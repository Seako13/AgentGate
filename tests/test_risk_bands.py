"""
Tests for risk_bands.py
"""

from risk_bands import get_band, Band, Action


def test_informational_band_19():
    result = get_band(19.0)
    assert result.band == Band.INFORMATIONAL
    assert result.action == Action.LOG_ONLY
    assert result.needs_human_approval is False


def test_watch_band_20():
    result = get_band(20.0)
    assert result.band == Band.WATCH
    assert result.action == Action.ALERT_ONLY


def test_watch_band_49():
    result = get_band(49.0)
    assert result.band == Band.WATCH


def test_contain_band_50():
    result = get_band(50.0)
    assert result.band == Band.CONTAIN
    assert result.action == Action.BLOCK_OR_REVOKE


def test_contain_band_79():
    result = get_band(79.0)
    assert result.band == Band.CONTAIN


def test_critical_band_80():
    result = get_band(80.0)
    assert result.band == Band.CRITICAL
    assert result.action == Action.ISOLATE_OR_HONEYPOT
    assert result.needs_human_approval is True


def test_known_malicious_floor_15():
    """Score 15 with known_malicious=True → floor to 50 (Contain)."""
    result = get_band(15.0, known_malicious=True)
    assert result.band == Band.CONTAIN
    assert result.score_after_floor == 50.0
    assert result.was_floored is True


def test_known_malicious_no_floor_60():
    """Score 60 with known_malicious=True → stays 60 (Contain)."""
    result = get_band(60.0, known_malicious=True)
    assert result.band == Band.CONTAIN
    assert result.score_after_floor == 60.0
    assert result.was_floored is False


def test_not_known_malicious_15():
    """Score 15 with known_malicious=False → Informational."""
    result = get_band(15.0, known_malicious=False)
    assert result.band == Band.INFORMATIONAL
    assert result.score_after_floor == 15.0
    assert result.was_floored is False


def test_known_malicious_80_unchanged():
    """Score 80 with known_malicious=True → stays 80 (Critical)."""
    result = get_band(80.0, known_malicious=True)
    assert result.band == Band.CRITICAL
    assert result.score_after_floor == 80.0
    assert result.was_floored is False