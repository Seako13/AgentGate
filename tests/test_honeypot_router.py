"""
Tests for honeypot_router.py — Phase 4

Tests the full decision table from Section 5.
"""

from honeypot_router import HoneypotRouter


def test_low_risk_below_threshold_unknown():
    """Risk < 30, unknown → No honeypot (too low-value)."""
    router = HoneypotRouter()
    result = router.decide(25.0, False)
    assert result.should_route is False
    assert "below honeypot threshold" in result.reason


def test_medium_risk_unknown_sweet_spot():
    """Risk 30–60, unknown → Yes honeypot (intelligence sweet spot)."""
    router = HoneypotRouter()
    result = router.decide(45.0, False)
    assert result.should_route is True
    assert "intelligence-gathering target" in result.reason


def test_medium_risk_known_malicious_block():
    """Risk 30–60, known malicious → No honeypot (block directly)."""
    router = HoneypotRouter()
    result = router.decide(55.0, True)
    assert result.should_route is False
    assert "nothing new to learn" in result.reason


def test_high_risk_known_malicious_block():
    """Risk > 60, known malicious → No honeypot (too dangerous)."""
    router = HoneypotRouter()
    result = router.decide(85.0, True)
    assert result.should_route is False
    assert "too dangerous" in result.reason


def test_high_risk_unknown_honeypot():
    """Risk > 60, unknown → Yes honeypot (highest intelligence value)."""
    router = HoneypotRouter()
    result = router.decide(95.0, False)
    assert result.should_route is True
    assert "highest intelligence value" in result.reason


def test_risk_60_unknown_honeypot():
    """Risk exactly 60, unknown → Yes honeypot (boundary test)."""
    router = HoneypotRouter()
    result = router.decide(60.0, False)
    assert result.should_route is True


def test_risk_60_known_malicious_block():
    """Risk exactly 60, known malicious → No honeypot (boundary test)."""
    router = HoneypotRouter()
    result = router.decide(60.0, True)
    assert result.should_route is False


def test_risk_30_unknown_honeypot():
    """Risk exactly 30, unknown → Yes honeypot (boundary test)."""
    router = HoneypotRouter()
    result = router.decide(30.0, False)
    assert result.should_route is True