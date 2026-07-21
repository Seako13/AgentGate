#!/usr/bin/env python3
"""
AgentGate — Main Orchestrator (Phase 5)

Wires together all modules into a complete pipeline:
classify → correlate → threat_intel → apply floor → get_band →
llm_reasoner (advisory + divergence) → honeypot_router (if Critical) →
enforcement → alert → feedback
"""

import logging
from datetime import datetime
from typing import Optional, Dict, Any

# ── Import all modules ──────────────────────────────────────────────────
from config import config
from event_severity import classify_event, parse_auth_log
from correlation_engine import CorrelationEngine
from threat_intel import ThreatIntel
from risk_bands import get_band
from llm_reasoner import LLMReasoner, LLMResponse
from honeypot_router import HoneypotRouter
from enforcement_engine import EnforcementEngine
from mobile_alerts import MobileAlertService
from feedback_loop import FeedbackLoop, Incident, IncidentOutcome

# ── Configure logging ────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class AgentGate:
    """
    Main orchestration engine for AgentGate.

    Pipeline:
    1. classify → 2. correlate → 3. threat_intel → 4. apply floor →
    5. get_band → 6. llm_reasoner (advisory + divergence) →
    7. honeypot_router (if Critical) → 8. enforcement → 9. alert → 10. feedback
    """

    def __init__(self):
        self.correlation_engine = CorrelationEngine()
        self.threat_intel = ThreatIntel()
        self.llm_reasoner = LLMReasoner()
        self.honeypot_router = HoneypotRouter()
        self.enforcement_engine = EnforcementEngine(environment="lab")
        self.mobile_alerts = MobileAlertService()
        self.feedback_loop = FeedbackLoop()
        self._incident_counter = 0

    # ── Main Pipeline ──────────────────────────────────────────────────────

    def process_log(self, log_line: str, source: str = "auth.log") -> Dict[str, Any]:
        """
        Process a single log line through the full pipeline.

        Returns:
            Dict with incident_id, event, band, action, reasoning, etc.
        """
        # 1. Classify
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

        # 4. Apply floor and get band
        band_result = get_band(correlation_score, known_malicious)

        # 5. LLM Reasoner (advisory)
        llm_response = None
        if correlation_score >= 30:
            event_data = {
                "source_ip": event.source_ip,
                "event_type": event.event_type,
                "risk_score": correlation_score,
                "events": self.correlation_engine._windows.get(event.source_ip, [])
            }
            try:
                llm_response = self.llm_reasoner.reason(event_data)
            except Exception as e:
                logger.error(f"LLM reasoning failed: {e}")

        # 6. Check divergence
        divergence_flag = False
        if llm_response and hasattr(llm_response, 'risk_score'):
            divergence_flag = abs(llm_response.risk_score - correlation_score) > 20

        # 7. Honeypot routing (only for Critical band)
        honeypot_decision = None
        if band_result.band == "CRITICAL":
            honeypot_decision = self.honeypot_router.decide(
                correlation_score, known_malicious
            )

        # 8. Determine enforcement action
        action = band_result.action
        needs_approval = band_result.needs_human_approval

        # If honeypot routing says yes, override enforcement
        if honeypot_decision and honeypot_decision.should_route:
            action = "HONEYPOT"
            needs_approval = False

        # 9. Execute enforcement
        if action == "LOG_ONLY":
            enforcement_result = self.enforcement_engine.enforce(
                "LOG_ONLY", event.source_ip, correlation_score,
                "Logging event for informational purposes"
            )
        elif action == "ALERT_ONLY":
            enforcement_result = self.enforcement_engine.enforce(
                "ALERT_ONLY", event.source_ip, correlation_score,
                "Alerting operator for monitoring"
            )
        elif action == "BLOCK_OR_REVOKE" or action == "BLOCK_IP":
            enforcement_result = self.enforcement_engine.enforce(
                "BLOCK_IP", event.source_ip, correlation_score,
                f"Blocking IP due to risk score {correlation_score}"
            )
        elif action == "HONEYPOT":
            enforcement_result = self.enforcement_engine.enforce(
                "LOG_ONLY", event.source_ip, correlation_score,
                f"Routing to honeypot: {honeypot_decision.reason if honeypot_decision else 'No reason provided'}"
            )
        elif action in ["ISOLATE_OR_HONEYPOT", "ISOLATE"]:
            enforcement_result = self.enforcement_engine.enforce(
                "ISOLATE", event.source_ip, correlation_score,
                f"Isolating asset due to risk score {correlation_score}",
                needs_approval=needs_approval
            )
        else:
            enforcement_result = self.enforcement_engine.enforce(
                "LOG_ONLY", event.source_ip, correlation_score,
                f"Default action for {action}"
            )

        # 10. Mobile Alert (only for Critical band)
        alert = None
        if correlation_score >= config.MOBILE_ALERT_MIN_RISK_SCORE:
            classification = "MALICIOUS"
            if llm_response and hasattr(llm_response, 'classification'):
                classification = llm_response.classification

            alert = self.mobile_alerts.send_alert(
                classification=classification,
                risk_score=int(correlation_score),
                source_ip=event.source_ip,
                mitre_tactic=llm_response.mitre_tactic if llm_response else "Unknown",
                mitre_technique=llm_response.mitre_technique if llm_response else "Unknown",
                action_taken=action,
                reasoning=llm_response.reasoning if llm_response else "No LLM reasoning available"
            )

        # 11. Feedback Loop
        self._incident_counter += 1
        incident = Incident(
            incident_id=f"inc-{self._incident_counter:05d}",
            source_ip=event.source_ip,
            event_type=event.event_type,
            risk_score=correlation_score,
            action_taken=action,
            timestamp=datetime.now()
        )
        if llm_response and hasattr(llm_response, 'risk_score'):
            incident.llm_risk_score = llm_response.risk_score
            incident.divergence_flag = divergence_flag
        self.feedback_loop.add_incident(incident)

        # ── Return result ──────────────────────────────────────────────────
        return {
            "status": "processed",
            "incident_id": incident.incident_id,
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
            "honeypot": honeypot_decision.__dict__ if honeypot_decision else None,
            "llm": {
                "classification": llm_response.classification if llm_response else None,
                "risk_score": llm_response.risk_score if llm_response else None,
                "reasoning": llm_response.reasoning if llm_response else None,
            },
            "divergence_flag": divergence_flag,
            "alert_delivered": alert.delivered if alert else False,
            "timestamp": datetime.now().isoformat()
        }

    # ── Utility Methods ───────────────────────────────────────────────────

    def get_stats(self) -> Dict[str, Any]:
        """Get system statistics."""
        return {
            "total_incidents": self._incident_counter,
            "feedback": self.feedback_loop.get_stats(),
            "pending_approvals": self.enforcement_engine.get_pending_approvals(),
            "alert_count": len(self.mobile_alerts.get_alert_log())
        }

    def approve_action(self, approval_id: str) -> bool:
        """Approve a pending enforcement action."""
        return self.enforcement_engine.approve_action(approval_id)


# ── Quick Demo ──────────────────────────────────────────────────────────

def main():
    """Quick demo of AgentGate processing a sample log."""
    agent = AgentGate()

    # Sample SSH brute-force logs
    sample_logs = [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
    ]

    for log in sample_logs:
        result = agent.process_log(log)
        print(f"Processed: {result['incident_id']} → {result['action']}")

    print("\n=== System Statistics ===")
    import json
    print(json.dumps(agent.get_stats(), indent=2, default=str))


if __name__ == "__main__":
    main()