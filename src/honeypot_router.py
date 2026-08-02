"""
AgentGate — Honeypot Routing Engine (Phase 4)

Implements the full decision table from Section 5 of the Requirements spec.
Runs **before** enforcement for Critical-band events (Section 5 precedence).
"""

from dataclasses import dataclass
from typing import Optional

from .config import config


@dataclass
class HoneypotDecision:
    """Result of the honeypot routing decision."""
    should_route: bool
    reason: str
    risk_score: float
    known_malicious: bool


class HoneypotRouter:
    """
    Full decision table for honeypot routing per Section 5.

    This is NOT an if/elif chain with silent fallthrough — every combination
    is explicitly accounted for.
    """

    def decide(self, risk_score: float, known_malicious: bool) -> HoneypotDecision:
        """
        Determine whether to route an attacker to the honeypot.

        Args:
            risk_score: The correlation-engine risk score.
            known_malicious: True if any threat intelligence feed flagged this IP.

        Returns:
            HoneypotDecision with should_route, reason, and context.
        """
        score = float(risk_score)

        # ── Full decision table per Section 5 ──────────────────────────────

        # Rule 1: Risk < 30 → Too low-value for honeypot
        if score < config.HONEYPOT_MIN_RISK_SCORE:
            return HoneypotDecision(
                should_route=False,
                reason=f"Risk score {score} below honeypot threshold ({config.HONEYPOT_MIN_RISK_SCORE}) — too low-value",
                risk_score=score,
                known_malicious=known_malicious,
            )

        # Rule 2: 30–60, Unknown → Intelligence sweet spot
        if 30 <= score <= 60 and not known_malicious:
            return HoneypotDecision(
                should_route=True,
                reason="Medium-risk unknown attacker — prime intelligence-gathering target",
                risk_score=score,
                known_malicious=known_malicious,
            )

        # Rule 3: 30–60, Known malicious → Block directly
        if 30 <= score <= 60 and known_malicious:
            return HoneypotDecision(
                should_route=False,
                reason="Medium-risk but already known-malicious — nothing new to learn, blocking directly",
                risk_score=score,
                known_malicious=known_malicious,
            )

        # Rule 4: > 60, Known malicious → Too dangerous for honeypot
        if score > 60 and known_malicious:
            return HoneypotDecision(
                should_route=False,
                reason=f"Risk score {score} with known-malicious flag — too dangerous to risk exposing honeypot fidelity",
                risk_score=score,
                known_malicious=known_malicious,
            )

        # Rule 5: > 60, Unknown → Highest intelligence value
        if score > 60 and not known_malicious:
            return HoneypotDecision(
                should_route=True,
                reason=f"High-risk unknown attacker (score {score}) — highest intelligence value, routing to honeypot",
                risk_score=score,
                known_malicious=known_malicious,
            )

        # ── Fallback (should never be reached — but here for completeness) ──
        return HoneypotDecision(
            should_route=False,
            reason=f"Fallback: no explicit rule matched for score {score}, known_malicious={known_malicious}",
            risk_score=score,
            known_malicious=known_malicious,
        )