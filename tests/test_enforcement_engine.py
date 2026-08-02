"""
Tests for enforcement_engine.py — Phase 5
"""

from src.enforcement_engine import EnforcementEngine, Action
from src.risk_bands import Band


def test_log_only():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("LOG_ONLY", "10.0.0.1", 15.0, "Test log")
    assert result.success is True
    assert result.action == "LOG_ONLY"


def test_alert_only():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("ALERT_ONLY", "10.0.0.1", 35.0, "Test alert")
    assert result.success is True
    assert result.action == "ALERT_ONLY"


def test_block_ip_lab():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("BLOCK_IP", "10.0.0.1", 60.0, "Test block")
    assert result.success is True
    assert "SIMULATED" in result.message


def test_revoke_jwt():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("REVOKE_JWT", "user123", 70.0, "Test revocation")
    assert result.success is True
    assert result.action == "REVOKE_JWT"


def test_micro_segmentation():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("ISOLATE", "10.0.0.1", 85.0, "Test isolation")
    assert result.success is True
    assert result.action == "MICRO_SEGMENTATION"


def test_interface_shutdown_lab():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("SHUTDOWN", "eth0", 95.0, "Test shutdown")
    assert result.success is True
    assert "SIMULATED" in result.message


def test_approval_stub():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("ISOLATE", "10.0.0.1", 85.0,
                            "Test isolation with approval", needs_approval=True)
    assert result.success is False
    assert "Approval required" in result.message
    assert "approval_id" in result.details


def test_pending_approvals():
    engine = EnforcementEngine(environment="lab")
    engine.enforce("ISOLATE", "10.0.0.1", 85.0,
                   "Test isolation with approval", needs_approval=True)
    pending = engine.get_pending_approvals()
    assert len(pending) == 1
    assert pending[0]["action"] == "ISOLATE"


def test_approve_action():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("ISOLATE", "10.0.0.1", 85.0,
                            "Test isolation with approval", needs_approval=True)
    approval_id = result.details["approval_id"]
    assert engine.approve_action(approval_id) is True
    pending = engine.get_pending_approvals()
    assert len(pending) == 0


def test_action_log():
    engine = EnforcementEngine(environment="lab")
    engine.enforce("LOG_ONLY", "10.0.0.1", 15.0, "Test log")
    engine.enforce("BLOCK_IP", "10.0.0.2", 60.0, "Test block")
    log = engine.get_action_log()
    assert len(log) == 2
    assert log[0].action == "LOG_ONLY"
    assert log[1].action == "BLOCK_IP"


def test_unknown_action():
    engine = EnforcementEngine(environment="lab")
    result = engine.enforce("UNKNOWN_ACTION", "10.0.0.1", 15.0, "Test")
    assert result.success is False
    assert "Unknown action" in result.message