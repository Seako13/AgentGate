"""
Tests for mobile_alerts.py — Phase 5
"""

from mobile_alerts import MobileAlertService
from config import config


def test_alert_creation():
    service = MobileAlertService()
    alert = service.send_alert(
        classification="MALICIOUS",
        risk_score=95,
        source_ip="10.10.10.5",
        mitre_tactic="Credential Access",
        mitre_technique="T1110",
        action_taken="BLOCK_IP",
        reasoning="Coordinated attack detected"
    )
    assert alert.classification == "MALICIOUS"
    assert alert.risk_score == 95
    assert alert.source_ip == "10.10.10.5"
    assert alert.delivered is True


def test_alert_below_threshold():
    service = MobileAlertService()
    alert = service.send_alert(
        classification="SUSPICIOUS",
        risk_score=45,
        source_ip="10.10.10.6",
        mitre_tactic="Discovery",
        mitre_technique="T1046",
        action_taken="ALERT_ONLY",
        reasoning="Port scan detected"
    )
    assert alert.delivered is True
    assert alert.risk_score == 45


def test_alert_log():
    service = MobileAlertService()
    service.send_alert("MALICIOUS", 95, "10.10.10.5",
                       "Credential Access", "T1110",
                       "BLOCK_IP", "Test")
    service.send_alert("SUSPICIOUS", 45, "10.10.10.6",
                       "Discovery", "T1046",
                       "ALERT_ONLY", "Test")
    log = service.get_alert_log()
    assert len(log) == 2


def test_alert_clear_log():
    service = MobileAlertService()
    service.send_alert("MALICIOUS", 95, "10.10.10.5",
                       "Credential Access", "T1110",
                       "BLOCK_IP", "Test")
    assert len(service.get_alert_log()) == 1
    service.clear_log()
    assert len(service.get_alert_log()) == 0


def test_telegram_simulation():
    # Without a real token, it should simulate delivery
    service = MobileAlertService()
    alert = service.send_alert(
        classification="MALICIOUS",
        risk_score=95,
        source_ip="10.10.10.5",
        mitre_tactic="Credential Access",
        mitre_technique="T1110",
        action_taken="BLOCK_IP",
        reasoning="Test telegram simulation"
    )
    assert alert.delivered is True