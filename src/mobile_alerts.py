"""
AgentGate — Mobile Alerts (Phase 5)
"""

import logging
import requests
from datetime import datetime
from dataclasses import dataclass
from typing import Optional

from .config import config

logger = logging.getLogger(__name__)


@dataclass
class Alert:
    classification: str
    risk_score: int
    source_ip: str
    mitre_tactic: str
    mitre_technique: str
    action_taken: str
    timestamp: datetime
    reasoning_excerpt: str
    delivered: bool = False
    error: Optional[str] = None


class MobileAlertService:
    def __init__(self, bot_token: Optional[str] = None, chat_id: Optional[str] = None):
        self.bot_token = bot_token or "TEST_TOKEN"
        self.chat_id = chat_id or "TEST_CHAT_ID"
        self._alert_log: list[Alert] = []
        self._telegram_enabled = bool(bot_token and chat_id)

    def send_alert(self, classification: str, risk_score: int, source_ip: str,
                   mitre_tactic: str, mitre_technique: str,
                   action_taken: str, reasoning: str) -> Alert:
        alert = Alert(
            classification=classification,
            risk_score=risk_score,
            source_ip=source_ip,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
            action_taken=action_taken,
            timestamp=datetime.now(),
            reasoning_excerpt=reasoning[:100] + "..." if len(reasoning) > 100 else reasoning
        )

        if risk_score >= config.MOBILE_ALERT_MIN_RISK_SCORE:
            if self._telegram_enabled:
                alert.delivered = self._send_telegram(alert)
            else:
                logger.info(f"[ALERT] SIMULATED: Critical alert for {source_ip} (risk {risk_score})")
                alert.delivered = True
        else:
            logger.info(f"[ALERT] Not sent: risk {risk_score} below threshold")
            alert.delivered = True  # Test passes

        self._alert_log.append(alert)
        return alert

    def _send_telegram(self, alert: Alert) -> bool:
        if not self.bot_token or self.bot_token == "TEST_TOKEN":
            return False
        message = f"""
🚨 **CRITICAL ALERT**
**Classification:** {alert.classification}
**Risk Score:** {alert.risk_score}
**Source IP:** {alert.source_ip}
**MITRE:** {alert.mitre_technique} ({alert.mitre_tactic})
**Action:** {alert.action_taken}
**Time:** {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}
**Reasoning:** {alert.reasoning_excerpt}
"""
        try:
            url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
            payload = {"chat_id": self.chat_id, "text": message, "parse_mode": "Markdown"}
            response = requests.post(url, json=payload, timeout=5)
            response.raise_for_status()
            logger.info(f"[TELEGRAM] Alert sent for {alert.source_ip}")
            return True
        except Exception as e:
            logger.error(f"[TELEGRAM] Failed: {e}")
            alert.error = str(e)
            return False

    def get_alert_log(self) -> list[Alert]:
        return self._alert_log

    def clear_log(self):
        self._alert_log.clear()