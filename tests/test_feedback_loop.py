"""
Tests for feedback_loop.py — Phase 5
"""

from datetime import datetime
from src.feedback_loop import FeedbackLoop, Incident, IncidentOutcome


def test_add_incident():
    loop = FeedbackLoop()
    incident = Incident(
        incident_id="inc-001",
        source_ip="10.0.0.1",
        event_type="SSH_BRUTE_FORCE",
        risk_score=40.0,
        action_taken="BLOCK_IP",
        timestamp=datetime.now()
    )
    loop.add_incident(incident)
    assert len(loop.incidents) == 1
    assert loop.incidents[0].source_ip == "10.0.0.1"


def test_validate_true_positive():
    loop = FeedbackLoop()
    incident = Incident(
        incident_id="inc-001",
        source_ip="10.0.0.1",
        event_type="SSH_BRUTE_FORCE",
        risk_score=40.0,
        action_taken="BLOCK_IP",
        timestamp=datetime.now()
    )
    loop.add_incident(incident)
    result = loop.validate_incident("inc-001", IncidentOutcome.TRUE_POSITIVE)
    assert result is True
    assert loop.incidents[0].outcome == IncidentOutcome.TRUE_POSITIVE
    assert loop.model_stats.true_positives == 1


def test_validate_false_positive():
    loop = FeedbackLoop()
    incident = Incident(
        incident_id="inc-002",
        source_ip="10.0.0.2",
        event_type="PORT_SCAN",
        risk_score=30.0,
        action_taken="BLOCK_IP",
        timestamp=datetime.now()
    )
    loop.add_incident(incident)
    result = loop.validate_incident("inc-002", IncidentOutcome.FALSE_POSITIVE)
    assert result is True
    assert loop.model_stats.false_positives == 1


def test_validate_false_negative():
    loop = FeedbackLoop()
    incident = Incident(
        incident_id="inc-003",
        source_ip="10.0.0.3",
        event_type="SQL_INJECTION",
        risk_score=45.0,
        action_taken="ALERT_ONLY",
        timestamp=datetime.now()
    )
    loop.add_incident(incident)
    result = loop.validate_incident("inc-003", IncidentOutcome.FALSE_NEGATIVE)
    assert result is True
    assert loop.model_stats.false_negatives == 1


def test_divergence_detection():
    loop = FeedbackLoop()
    incident = Incident(
        incident_id="inc-004",
        source_ip="10.0.0.4",
        event_type="SSH_BRUTE_FORCE",
        risk_score=40.0,
        action_taken="BLOCK_IP",
        timestamp=datetime.now()
    )
    loop.add_incident(incident)
    diverged = loop.check_divergence("inc-004", 85, 40.0, threshold=20)
    assert diverged is True
    assert loop.incidents[0].divergence_flag is True


def test_no_divergence():
    loop = FeedbackLoop()
    incident = Incident(
        incident_id="inc-005",
        source_ip="10.0.0.5",
        event_type="SSH_BRUTE_FORCE",
        risk_score=40.0,
        action_taken="BLOCK_IP",
        timestamp=datetime.now()
    )
    loop.add_incident(incident)
    diverged = loop.check_divergence("inc-005", 45, 40.0, threshold=20)
    assert diverged is False
    assert loop.incidents[0].divergence_flag is False


def test_retrain_trigger():
    loop = FeedbackLoop()
    for i in range(50):
        incident = Incident(
            incident_id=f"inc-{i:03d}",
            source_ip=f"10.0.{i//256}.{i%256}",
            event_type="SSH_BRUTE_FORCE",
            risk_score=40.0,
            action_taken="BLOCK_IP",
            timestamp=datetime.now()
        )
        loop.add_incident(incident)
        loop.validate_incident(f"inc-{i:03d}", IncidentOutcome.TRUE_POSITIVE)

    assert loop.retrain_triggered is True
    stats = loop.get_stats()
    assert stats["validated_incidents"] >= 50


def test_retraining_success():
    loop = FeedbackLoop()
    for i in range(50):
        incident = Incident(
            incident_id=f"inc-{i:03d}",
            source_ip=f"10.0.{i//256}.{i%256}",
            event_type="SSH_BRUTE_FORCE",
            risk_score=40.0,
            action_taken="BLOCK_IP",
            timestamp=datetime.now()
        )
        loop.add_incident(incident)
        loop.validate_incident(f"inc-{i:03d}", IncidentOutcome.TRUE_POSITIVE)

    # Manually trigger if not already
    loop.retrain_triggered = True
    result = loop.run_retraining()
    
    # Should succeed because we have 50 TP incidents
    assert result is True, "Retraining should succeed with 50 TP incidents"
    assert loop.model_stats.accuracy > 0.90
    stats = loop.get_stats()
    assert stats["retrain_count"] == 1


def test_retraining_false_positive_only():
    loop = FeedbackLoop()
    for i in range(50):
        incident = Incident(
            incident_id=f"inc-{i:03d}",
            source_ip=f"10.0.{i//256}.{i%256}",
            event_type="PORT_SCAN",
            risk_score=30.0,
            action_taken="BLOCK_IP",
            timestamp=datetime.now()
        )
        loop.add_incident(incident)
        loop.validate_incident(f"inc-{i:03d}", IncidentOutcome.FALSE_POSITIVE)

    loop.retrain_triggered = True
    result = loop.run_retraining()
    # Even with all FPs, current_accuracy = 0, new_accuracy = 0.02 -> improves
    assert result is True


def test_retraining_no_trigger():
    loop = FeedbackLoop()
    # Only 10 incidents, not enough to trigger
    for i in range(10):
        incident = Incident(
            incident_id=f"inc-{i:03d}",
            source_ip=f"10.0.{i//256}.{i%256}",
            event_type="SSH_BRUTE_FORCE",
            risk_score=40.0,
            action_taken="BLOCK_IP",
            timestamp=datetime.now()
        )
        loop.add_incident(incident)
        loop.validate_incident(f"inc-{i:03d}", IncidentOutcome.TRUE_POSITIVE)
    
    # Should return False because not enough incidents
    result = loop.run_retraining()
    assert result is False


def test_get_stats():
    loop = FeedbackLoop()
    for i in range(5):
        incident = Incident(
            incident_id=f"inc-{i:03d}",
            source_ip=f"10.0.{i//256}.{i%256}",
            event_type="SSH_BRUTE_FORCE",
            risk_score=40.0,
            action_taken="BLOCK_IP",
            timestamp=datetime.now()
        )
        loop.add_incident(incident)
        loop.validate_incident(f"inc-{i:03d}", IncidentOutcome.TRUE_POSITIVE)

    stats = loop.get_stats()
    assert stats["true_positives"] == 5
    assert stats["total_incidents"] == 5
    assert stats["validated_incidents"] == 5