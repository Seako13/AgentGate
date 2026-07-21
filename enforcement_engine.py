"""
AgentGate — Zero-Trust Enforcement Engine (Phase 5)
"""

import logging
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List

from risk_bands import Band, Action
from config import config

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class EnforcementResult:
    success: bool
    action: str
    target: str
    timestamp: datetime
    message: str
    details: dict = field(default_factory=dict)


class EnforcementEngine:
    def __init__(self, environment: str = "lab"):
        self.environment = environment
        self._action_log: List[EnforcementResult] = []
        self._pending_approvals: List[dict] = []

    def enforce(self, action: str, target: str, risk_score: float,
                reasoning: str, needs_approval: bool = False) -> EnforcementResult:
        if needs_approval and self.environment == "lab":
            result = self._lab_approval_stub(action, target, risk_score, reasoning)
            self._action_log.append(result)
            return result
        elif needs_approval:
            result = self._queue_for_approval(action, target, risk_score, reasoning)
            self._action_log.append(result)
            return result

        if action in ["LOG_ONLY"]:
            result = self._log_only(target, risk_score, reasoning)
        elif action in ["ALERT_ONLY"]:
            result = self._alert_only(target, risk_score, reasoning)
        elif action in ["BLOCK_OR_REVOKE", "BLOCK_IP"]:
            result = self._block_ip(target, risk_score, reasoning)
        elif action in ["REVOKE_JWT"]:
            result = self._revoke_jwt(target, risk_score, reasoning)
        elif action in ["ISOLATE"]:
            result = self._micro_segmentation(target, risk_score, reasoning)
        elif action in ["SHUTDOWN"]:
            result = self._interface_shutdown(target, risk_score, reasoning)
        else:
            result = EnforcementResult(
                success=False,
                action=action,
                target=target,
                timestamp=datetime.now(),
                message=f"Unknown action: {action}",
                details={}
            )

        self._action_log.append(result)
        return result

    def _log_only(self, target: str, risk_score: float, reasoning: str) -> EnforcementResult:
        logger.info(f"[LOG] Target: {target}, Risk: {risk_score}")
        return EnforcementResult(
            success=True,
            action="LOG_ONLY",
            target=target,
            timestamp=datetime.now(),
            message="Event logged only — no enforcement",
            details={"risk_score": risk_score, "reasoning": reasoning}
        )

    def _alert_only(self, target: str, risk_score: float, reasoning: str) -> EnforcementResult:
        logger.warning(f"[ALERT] Target: {target}, Risk: {risk_score}")
        return EnforcementResult(
            success=True,
            action="ALERT_ONLY",
            target=target,
            timestamp=datetime.now(),
            message="Dashboard alert generated — no enforcement",
            details={"risk_score": risk_score, "reasoning": reasoning}
        )

    def _block_ip(self, ip: str, risk_score: float, reasoning: str) -> EnforcementResult:
        if self.environment == "lab":
            logger.info(f"[LAB] Simulating IP block for {ip}")
            return EnforcementResult(
                success=True,
                action="BLOCK_IP",
                target=ip,
                timestamp=datetime.now(),
                message=f"SIMULATED: IP {ip} blocked (lab mode)",
                details={"risk_score": risk_score, "reasoning": reasoning}
            )
        try:
            subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            return EnforcementResult(
                success=True,
                action="BLOCK_IP",
                target=ip,
                timestamp=datetime.now(),
                message=f"IP {ip} blocked via iptables",
                details={"risk_score": risk_score, "reasoning": reasoning}
            )
        except subprocess.CalledProcessError as e:
            return EnforcementResult(
                success=False,
                action="BLOCK_IP",
                target=ip,
                timestamp=datetime.now(),
                message=f"Failed to block IP {ip}: {e}",
                details={"error": str(e)}
            )

    def _revoke_jwt(self, user_id: str, risk_score: float, reasoning: str) -> EnforcementResult:
        logger.info(f"[JWT_REVOKE] Revoking tokens for {user_id}")
        return EnforcementResult(
            success=True,
            action="REVOKE_JWT",
            target=user_id,
            timestamp=datetime.now(),
            message=f"JWT tokens revoked for {user_id} (simulated)",
            details={"risk_score": risk_score, "reasoning": reasoning}
        )

    def _micro_segmentation(self, ip: str, risk_score: float, reasoning: str) -> EnforcementResult:
        logger.info(f"[SEGMENT] Isolating {ip}")
        return EnforcementResult(
            success=True,
            action="MICRO_SEGMENTATION",
            target=ip,
            timestamp=datetime.now(),
            message=f"Asset {ip} isolated via micro-segmentation (simulated)",
            details={"risk_score": risk_score, "reasoning": reasoning}
        )

    def _interface_shutdown(self, interface: str, risk_score: float, reasoning: str) -> EnforcementResult:
        if self.environment == "lab":
            return EnforcementResult(
                success=True,
                action="INTERFACE_SHUTDOWN",
                target=interface,
                timestamp=datetime.now(),
                message=f"SIMULATED: Interface {interface} shutdown (lab mode)",
                details={"risk_score": risk_score, "reasoning": reasoning}
            )
        try:
            subprocess.run(["ip", "link", "set", interface, "down"], check=True)
            return EnforcementResult(
                success=True,
                action="INTERFACE_SHUTDOWN",
                target=interface,
                timestamp=datetime.now(),
                message=f"Interface {interface} shut down",
                details={"risk_score": risk_score, "reasoning": reasoning}
            )
        except subprocess.CalledProcessError as e:
            return EnforcementResult(
                success=False,
                action="INTERFACE_SHUTDOWN",
                target=interface,
                timestamp=datetime.now(),
                message=f"Failed to shut down interface {interface}: {e}",
                details={"error": str(e)}
            )

    def _lab_approval_stub(self, action: str, target: str,
                           risk_score: float, reasoning: str) -> EnforcementResult:
        approval_id = f"approval_{int(time.time())}"
        self._pending_approvals.append({
            "id": approval_id,
            "action": action,
            "target": target,
            "risk_score": risk_score,
            "reasoning": reasoning,
            "status": "pending",
            "created": datetime.now()
        })
        return EnforcementResult(
            success=False,
            action=action,
            target=target,
            timestamp=datetime.now(),
            message=f"Approval required: {action} on {target}. Use dashboard to approve.",
            details={
                "approval_id": approval_id,
                "risk_score": risk_score,
                "reasoning": reasoning,
                "environment": "lab"
            }
        )

    def _queue_for_approval(self, action: str, target: str,
                            risk_score: float, reasoning: str) -> EnforcementResult:
        approval_id = f"approval_{int(time.time())}"
        self._pending_approvals.append({
            "id": approval_id,
            "action": action,
            "target": target,
            "risk_score": risk_score,
            "reasoning": reasoning,
            "status": "pending",
            "created": datetime.now()
        })
        return EnforcementResult(
            success=False,
            action=action,
            target=target,
            timestamp=datetime.now(),
            message=f"Action queued for human review (ID: {approval_id})",
            details={"approval_id": approval_id, "risk_score": risk_score, "reasoning": reasoning}
        )

    def approve_action(self, approval_id: str) -> bool:
        for item in self._pending_approvals:
            if item["id"] == approval_id:
                item["status"] = "approved"
                logger.info(f"[APPROVAL] Action {approval_id} approved")
                return True
        return False

    def get_pending_approvals(self) -> List[dict]:
        return [a for a in self._pending_approvals if a["status"] == "pending"]

    def get_action_log(self) -> List[EnforcementResult]:
        return self._action_log

    def clear_log(self):
        self._action_log.clear()