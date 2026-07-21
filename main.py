#!/usr/bin/env python3
"""
AgentGate — Main Orchestrator (Cloud-Ready)
"""

import json
import logging
from datetime import datetime

from config import config
from event_severity import parse_auth_log
from correlation_engine import CorrelationEngine
from threat_intel import ThreatIntel
from risk_bands import get_band
from enforcement_engine import EnforcementEngine

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AgentGate:
    def __init__(self):
        self.correlation_engine = CorrelationEngine()
        self.threat_intel = ThreatIntel()
        self.enforcement_engine = EnforcementEngine(environment="cloud")
        self._incident_counter = 0
        self.incident_history = []

    def process_log(self, log_line: str, source: str = "auth.log") -> dict:
        """Process a single log line through the full pipeline."""
        # 1. Parse
        event = parse_auth_log(log_line)
        if not event:
            return {"status": "skipped", "reason": "Unrecognized log format"}

        # 2. Correlate
        self.correlation_engine.add_event(event)
        window_result = self.correlation_engine.evaluate_window(event.source_ip)
        correlation_score = window_result["risk_score"]

        # 3. Threat Intel
        intel_result = self.threat_intel.lookup(event.source_ip)
        known_malicious = intel_result.known_malicious

        # 4. Risk Band
        band_result = get_band(correlation_score, known_malicious)

        # 5. Enforcement
        action = band_result.action
        enforcement_result = self.enforcement_engine.enforce(
            action, event.source_ip, correlation_score,
            f"Risk score {correlation_score} triggered {action}",
            needs_approval=band_result.needs_human_approval
        )

        # 6. Build result
        self._incident_counter += 1
        result = {
            "status": "processed",
            "incident_id": f"inc-{self._incident_counter:05d}",
            "event": {
                "source_ip": event.source_ip,
                "event_type": event.event_type,
                "severity": event.severity_base
            },
            "correlation_score": correlation_score,
            "band": band_result.band,
            "action": action,
            "enforcement": {
                "success": enforcement_result.success,
                "message": enforcement_result.message
            },
            "known_malicious": known_malicious,
            "timestamp": datetime.now().isoformat()
        }

        self.incident_history.append(result)
        return result

    def get_stats(self) -> dict:
        return {
            "total_incidents": self._incident_counter,
            "incident_history": self.incident_history[-50:],
            "pending_approvals": self.enforcement_engine.get_pending_approvals()
        }

    def clear_incidents(self):
        self.incident_history.clear()
        self._incident_counter = 0


# ── Demo ──────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    agent = AgentGate()
    sample_log = "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2"
    result = agent.process_log(sample_log)
    print(json.dumps(result, indent=2))