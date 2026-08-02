"""
Tests for threat_intel.py
"""

from src.threat_intel import ThreatIntel


def test_known_malicious_ip():
    ti = ThreatIntel()
    result = ti.lookup("10.10.10.5")
    assert result.known_malicious is True
    assert result.feed_used == "mock"


def test_known_benign_ip():
    ti = ThreatIntel()
    result = ti.lookup("8.8.8.8")
    assert result.known_malicious is False


def test_unknown_ip():
    ti = ThreatIntel()
    result = ti.lookup("192.168.1.999")
    assert result.known_malicious is False
    assert result.feed_used is None


def test_cache_hit():
    ti = ThreatIntel()
    result1 = ti.lookup("10.10.10.10")
    assert result1.cache_hit is False

    result2 = ti.lookup("10.10.10.10")
    assert result2.cache_hit is True


def test_cache_clear():
    ti = ThreatIntel()
    ti.lookup("10.10.10.5")
    ti.clear_cache()
    result = ti.lookup("10.10.10.5")
    assert result.cache_hit is False