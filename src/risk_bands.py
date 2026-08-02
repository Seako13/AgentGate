"""
AgentGate — Risk Bands & Enforcement Mapping
"""

from dataclasses import dataclass
from .config import config


class Band:
    INFORMATIONAL = "INFORMATIONAL"
    WATCH = "WATCH"
    CONTAIN = "CONTAIN"
    CRITICAL = "CRITICAL"


class Action:
    LOG_ONLY = "LOG_ONLY"
    ALERT_ONLY = "ALERT_ONLY"
    BLOCK_OR_REVOKE = "BLOCK_OR_REVOKE"
    ISOLATE_OR_HONEYPOT = "ISOLATE_OR_HONEYPOT"


@dataclass
class BandResult:
    band: str
    action: str
    needs_human_approval: bool
    score_after_floor: float
    was_floored: bool
    floor_reason: str = ""


def get_band(correlation_score: float, known_malicious: bool = False) -> BandResult:
    """Map a risk score to an enforcement band with known-malicious floor."""
    score = float(correlation_score)
    was_floored = False
    floor_reason = ""

    # Known-malicious floor rule
    if known_malicious and score < config.KNOWN_MALICIOUS_FLOOR:
        score = float(config.KNOWN_MALICIOUS_FLOOR)
        was_floored = True
        floor_reason = f"Known-malicious floor applied (score raised from {correlation_score} to {config.KNOWN_MALICIOUS_FLOOR})"

    # Map to band
    if score <= config.INFORMATIONAL_MAX:
        return BandResult(Band.INFORMATIONAL, Action.LOG_ONLY, False, score, was_floored, floor_reason)

    if score <= config.WATCH_MAX:
        return BandResult(Band.WATCH, Action.ALERT_ONLY, False, score, was_floored, floor_reason)

    if score <= config.CONTAIN_MAX:
        return BandResult(Band.CONTAIN, Action.BLOCK_OR_REVOKE, False, score, was_floored, floor_reason)

    # Critical: 80+
    return BandResult(Band.CRITICAL, Action.ISOLATE_OR_HONEYPOT, True, score, was_floored, floor_reason)