"""
Tests for correlation_engine.py
"""

from datetime import datetime, timedelta
from src.event_severity import Event, EventType
from src.correlation_engine import CorrelationEngine


def make_event(ip, event_type, severity, ts=None):
    return Event(ip, event_type, severity, ts or datetime.now(), {}, "test")


def test_coordinated_score_172_5():
    engine = CorrelationEngine()
    now = datetime.now()
    engine.add_event(make_event("10.0.0.1", EventType.SSH_BRUTE_FORCE, 40, now))
    engine.add_event(make_event("10.0.0.1", EventType.PORT_SCAN, 30, now))
    engine.add_event(make_event("10.0.0.1", EventType.SQL_INJECTION, 45, now))

    result = engine.evaluate_window("10.0.0.1")
    assert result["risk_score"] == 172.5
    assert result["is_coordinated"] is True


def test_two_same_coordinated_types_not_coordinated():
    engine = CorrelationEngine()
    now = datetime.now()
    engine.add_event(make_event("10.0.0.2", EventType.SSH_BRUTE_FORCE, 40, now))
    engine.add_event(make_event("10.0.0.2", EventType.SSH_BRUTE_FORCE, 40, now))

    result = engine.evaluate_window("10.0.0.2")
    assert result["is_coordinated"] is False
    assert result["risk_score"] == 80.0


def test_single_vector_score_144():
    engine = CorrelationEngine()
    now = datetime.now()
    for _ in range(3):
        engine.add_event(make_event("10.0.0.3", EventType.SSH_BRUTE_FORCE, 40, now))

    result = engine.evaluate_window("10.0.0.3")
    assert result["risk_score"] == 144.0
    assert result["is_single_vector_escalated"] is True


def test_two_of_same_type_not_escalated():
    engine = CorrelationEngine()
    now = datetime.now()
    engine.add_event(make_event("10.0.0.4", EventType.PORT_SCAN, 30, now))
    engine.add_event(make_event("10.0.0.4", EventType.PORT_SCAN, 30, now))

    result = engine.evaluate_window("10.0.0.4")
    assert result["risk_score"] == 60.0
    assert result["is_single_vector_escalated"] is False


def test_single_port_scan_score_30():
    engine = CorrelationEngine()
    now = datetime.now()
    engine.add_event(make_event("10.0.0.5", EventType.PORT_SCAN, 30, now))

    result = engine.evaluate_window("10.0.0.5")
    assert result["risk_score"] == 30.0


def test_old_events_purged():
    engine = CorrelationEngine()
    old = datetime.now() - timedelta(minutes=10)
    now = datetime.now()
    engine.add_event(make_event("10.0.0.6", EventType.PORT_SCAN, 30, old))
    engine.add_event(make_event("10.0.0.6", EventType.PORT_SCAN, 30, now))

    result = engine.evaluate_window("10.0.0.6")
    assert result["event_count"] == 1


def test_coordinated_supersedes_single_vector():
    engine = CorrelationEngine()
    now = datetime.now()
    for _ in range(3):
        engine.add_event(make_event("10.0.0.7", EventType.SSH_BRUTE_FORCE, 40, now))
    engine.add_event(make_event("10.0.0.7", EventType.PORT_SCAN, 30, now))

    result = engine.evaluate_window("10.0.0.7")
    assert result["risk_score"] == 225.0  # (3*40 + 30) * 1.5
    assert result["is_coordinated"] is True
    assert result["is_single_vector_escalated"] is False