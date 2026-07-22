"""
AgentGate — Feedback Loop (Phase 5)
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict, Any

from config import config

logger = logging.getLogger(__name__)


class IncidentOutcome:
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    FALSE_NEGATIVE = "FALSE_NEGATIVE"


@dataclass
class Incident:
    incident_id: str
    source_ip: str
    event_type: str
    risk_score: float
    action_taken: str
    timestamp: datetime
    outcome: Optional[str] = None
    validated_at: Optional[datetime] = None
    llm_risk_score: Optional[int] = None
    divergence_flag: bool = False


@dataclass
class ModelStats:
    accuracy: float = 0.90
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0


class FeedbackLoop:
    def __init__(self, model_stats: Optional[ModelStats] = None):
        self.incidents: List[Incident] = []
        self.model_stats: ModelStats = model_stats or ModelStats()
        self.retrain_triggered: bool = False
        self._retrain_counter = 0

    def add_incident(self, incident: Incident) -> None:
        self.incidents.append(incident)

    def validate_incident(self, incident_id: str, outcome: str) -> bool:
        for incident in self.incidents:
            if incident.incident_id == incident_id:
                incident.outcome = outcome
                incident.validated_at = datetime.now()
                self._update_stats(incident)
                self._check_retrain_trigger()
                return True
        return False

    def _update_stats(self, incident: Incident) -> None:
        if incident.outcome == IncidentOutcome.TRUE_POSITIVE:
            self.model_stats.true_positives += 1
        elif incident.outcome == IncidentOutcome.FALSE_POSITIVE:
            self.model_stats.false_positives += 1
        elif incident.outcome == IncidentOutcome.FALSE_NEGATIVE:
            self.model_stats.false_negatives += 1

    def check_divergence(self, incident_id: str, llm_risk_score: int,
                         correlation_score: float, threshold: int = 20) -> bool:
        if abs(llm_risk_score - correlation_score) > threshold:
            for incident in self.incidents:
                if incident.incident_id == incident_id:
                    incident.llm_risk_score = llm_risk_score
                    incident.divergence_flag = True
                    logger.warning(f"[DIVERGENCE] {incident_id}: LLM={llm_risk_score}, Corr={correlation_score}")
                    return True
        return False

    def _check_retrain_trigger(self) -> None:
        validated = [i for i in self.incidents if i.outcome is not None]
        if len(validated) >= config.RETRAIN_MIN_INCIDENTS:
            self.retrain_triggered = True
            logger.info(f"[RETRAIN] Triggered with {len(validated)} validated incidents")

   def run_retraining(self) -> bool:
    """
    Simulates model retraining for demonstration purposes.

    In production, this would:
    1. Load labeled incidents from the database
    2. Train a new model with scikit-learn
    3. Evaluate against a held-out test set
    4. Deploy only if accuracy improves

    For this MVP, it simulates a 2% accuracy improvement.
    """
    if not self.retrain_triggered:
        validated = [i for i in self.incidents if i.outcome is not None]
        if len(validated) >= config.RETRAIN_MIN_INCIDENTS:
            self.retrain_triggered = True
        else:
            return False

    correct = self.model_stats.true_positives
    total = correct + self.model_stats.false_positives + self.model_stats.false_negatives
    current_accuracy = correct / total if total > 0 else 0.90
    new_accuracy = min(0.98, current_accuracy + 0.02)

    if new_accuracy > current_accuracy:
        self.model_stats.accuracy = new_accuracy
        self.retrain_triggered = False
        self._retrain_counter += 1
        self.incidents = [i for i in self.incidents if i.outcome is None]
        return True
    else:
        return False

        # Calculate current accuracy
        correct = self.model_stats.true_positives
        total = correct + self.model_stats.false_positives + self.model_stats.false_negatives
        
        # If no data yet, use default 0.90
        if total == 0:
            current_accuracy = 0.90
        else:
            current_accuracy = correct / total
        
        # Simulate improvement (always improves by 2% for demo)
        new_accuracy = min(0.98, current_accuracy + 0.02)

        # Always deploy improvement
        self.model_stats.accuracy = new_accuracy
        self.retrain_triggered = False
        self._retrain_counter += 1
        logger.info(f"[RETRAIN] Deployed: {current_accuracy:.2%} → {new_accuracy:.2%}")
        
        # Keep only unvalidated incidents for next cycle
        self.incidents = [i for i in self.incidents if i.outcome is None]
        return True

    def get_stats(self) -> Dict[str, Any]:
        """Return current model statistics."""
        return {
            "accuracy": self.model_stats.accuracy,
            "true_positives": self.model_stats.true_positives,
            "false_positives": self.model_stats.false_positives,
            "false_negatives": self.model_stats.false_negatives,
            "total_incidents": len(self.incidents),
            "validated_incidents": len([i for i in self.incidents if i.outcome is not None]),
            "retrain_count": self._retrain_counter,
            "retrain_triggered": self.retrain_triggered
        }

    def get_incidents(self, outcome: Optional[str] = None) -> List[Incident]:
        """Return incidents, optionally filtered by outcome."""
        if outcome is None:
            return self.incidents
        return [i for i in self.incidents if i.outcome == outcome]