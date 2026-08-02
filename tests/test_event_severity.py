"""
Tests for event_severity.py
"""

from datetime import datetime
from event_severity import parse_auth_log, EventType


def test_parse_auth_log_valid():
    line = "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2"
    event = parse_auth_log(line)
    assert event is not None
    assert event.source_ip == "10.0.0.1"
    assert event.event_type == EventType.FAILED_LOGIN
    assert event.severity_base == 5


def test_parse_auth_log_invalid_user():
    line = "Jun 15 14:32:01 server sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 54321 ssh2"
    event = parse_auth_log(line)
    assert event is not None
    assert event.source_ip == "192.168.1.50"


def test_parse_auth_log_accepted_returns_none():
    line = "Jun 15 14:32:01 server sshd[1234]: Accepted password for root from 10.0.0.1 port 22 ssh2"
    assert parse_auth_log(line) is None


def test_parse_auth_log_garbage_returns_none():
    assert parse_auth_log("this is not a log line") is None


def test_parse_auth_log_empty_returns_none():
    assert parse_auth_log("") is None