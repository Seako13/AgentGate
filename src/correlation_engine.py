"""
AgentGate — Multi-Vector Correlation Engine (Phase 2)
"""

from datetime import datetime, timedelta
from .config import config
from src.event_severity import Event, EventType

_COORDINATED_TYPES = {
    EventType.SSH_BRUTE_FORCE,
    EventType.PORT_SCAN,
    EventType.SQL_INJECTION,
    EventType.MALICIOUS_WEB_REQUEST,
}

class CorrelationEngine:
    def __init__(self):
        self._windows = {}

    def add_event(self, event):
        ip = event.source_ip
        if ip not in self._windows:
            self._windows[ip] = []
        self._windows[ip].append(event)
        self._purge_old(ip, event.timestamp)

    def reclassify_window(self, source_ip: str) -> None:
        """Reclassify all events in a window after brute-force is detected."""
        events = self._windows.get(source_ip, [])
        if len(events) < config.SSH_BRUTE_FORCE_THRESHOLD:
            return
        
        # Count FAILED_LOGIN events
        failed_logins = [e for e in events if e.event_type == "FAILED_LOGIN"]
        
        # Also count already-upgraded SSH_BRUTE_FORCE events
        brute_force_events = [e for e in events if e.event_type == "SSH_BRUTE_FORCE"]
        
        # Total brute-force attempts = failed_logins + brute_force_events
        total_attempts = len(failed_logins) + len(brute_force_events)
        
        if total_attempts >= config.SSH_BRUTE_FORCE_THRESHOLD:
            # Upgrade all FAILED_LOGIN events to SSH_BRUTE_FORCE
            for event in events:
                if event.event_type == "FAILED_LOGIN":
                    event.event_type = "SSH_BRUTE_FORCE"
                    event.severity_base = config.SEVERITY_SSH_BRUTE_FORCE

    def evaluate_window(self, source_ip):
        events = self._windows.get(source_ip, [])
        if not events:
            return {
                "risk_score": 0.0,
                "is_coordinated": False,
                "is_single_vector_escalated": False,
                "event_count": 0,
            }

        base_score = sum(e.severity_base for e in events)
        event_count = len(events)
        distinct_types = {e.event_type for e in events}
        coordinated_types_present = distinct_types & _COORDINATED_TYPES

        if len(coordinated_types_present) >= 2:
            return {
                "risk_score": base_score * config.COORDINATED_MULTIPLIER,
                "is_coordinated": True,
                "is_single_vector_escalated": False,
                "event_count": event_count,
            }

        if len(distinct_types) == 1 and event_count >= 3:
            return {
                "risk_score": base_score * config.SINGLE_VECTOR_MULTIPLIER,
                "is_coordinated": False,
                "is_single_vector_escalated": True,
                "event_count": event_count,
            }

        return {
            "risk_score": float(base_score),
            "is_coordinated": False,
            "is_single_vector_escalated": False,
            "event_count": event_count,
        }

    def _purge_old(self, ip, reference_ts):
        cutoff = reference_ts - timedelta(minutes=config.WINDOW_MINUTES)
        self._windows[ip] = [e for e in self._windows[ip] if e.timestamp >= cutoff]