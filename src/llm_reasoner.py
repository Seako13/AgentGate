"""
AgentGate — LLM Reasoner (Phase 4)

Uses Groq Llama 3.3 70B to classify threats, generate reasoning traces,
and produce advisory recommendations.

Requires: GROQ_API_KEY in .env file
"""

import os
import json
from dataclasses import dataclass
from typing import Optional

from dotenv import load_dotenv
from groq import Groq

# Load environment variables from .env file
load_dotenv()


@dataclass
class LLMResponse:
    """Output contract from the LLM reasoning step."""
    classification: str  # MALICIOUS | SUSPICIOUS | BENIGN
    mitre_tactic: str
    mitre_technique: str
    risk_score: int  # 0-100
    reasoning: str
    recommended_action: str  # LOG | ALERT | BLOCK_IP | REVOKE_JWT | ISOLATE | HONEYPOT
    raw_response: Optional[str] = None
    validation_error: Optional[str] = None


class LLMReasoner:
    """LLM-based threat reasoning using Groq Llama 3.3 70B."""

    def __init__(self):
        self.api_key = os.getenv("GROQ_API_KEY")
        if not self.api_key:
            raise ValueError("GROQ_API_KEY not found in .env file")
        # Initialize the Groq client with the API key
        self.client = Groq(api_key=self.api_key)

    def build_prompt(self, event_data: dict) -> str:
        """Build a prompt for the LLM based on event data."""
        return f"""
You are a cybersecurity SOC analyst. Analyze this security event and respond in JSON format.

EVENT DATA:
{json.dumps(event_data, indent=2)}

RESPONSE FORMAT:
{{
    "classification": "MALICIOUS | SUSPICIOUS | BENIGN",
    "mitre_tactic": "Valid MITRE ATT&CK tactic name",
    "mitre_technique": "Valid MITRE technique ID (e.g., T1110)",
    "risk_score": 0-100,
    "reasoning": "Your plain-language reasoning here",
    "recommended_action": "LOG | ALERT | BLOCK_IP | REVOKE_JWT | ISOLATE | HONEYPOT"
}}

Return ONLY the JSON object. No other text.
"""

    def parse_response(self, response_text: str) -> dict:
        """Parse and validate the LLM response."""
        try:
            # Try to extract JSON from the response
            # Handle cases where the LLM might wrap it in markdown code blocks
            text = response_text.strip()
            if text.startswith("```json"):
                text = text.replace("```json", "").replace("```", "").strip()
            elif text.startswith("```"):
                text = text.replace("```", "").strip()

            data = json.loads(text)

            # Validate required fields
            required = ["classification", "mitre_tactic", "mitre_technique",
                        "risk_score", "reasoning", "recommended_action"]
            for field in required:
                if field not in data:
                    raise ValueError(f"Missing required field: {field}")

            # Validate classification
            if data["classification"] not in ["MALICIOUS", "SUSPICIOUS", "BENIGN"]:
                raise ValueError(f"Invalid classification: {data['classification']}")

            # Validate risk_score
            if not 0 <= data["risk_score"] <= 100:
                raise ValueError(f"Risk score out of range: {data['risk_score']}")

            # Validate recommended_action
            valid_actions = ["LOG", "ALERT", "BLOCK_IP", "REVOKE_JWT", "ISOLATE", "HONEYPOT"]
            if data["recommended_action"] not in valid_actions:
                raise ValueError(f"Invalid action: {data['recommended_action']}")

            return data

        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in LLM response: {e}") from e

    def reason(self, event_data: dict) -> LLMResponse:
        """
        Send event data to Groq and return a validated LLMResponse.

        Falls back to ML-only scoring if validation fails.
        """
        prompt = self.build_prompt(event_data)

        try:
            # Make the API call with the correct client initialization
            completion = self.client.chat.completions.create(
                model="llama-3.3-70b-versatile",
                messages=[
                    {"role": "system", "content": "You are a cybersecurity SOC analyst. Respond only in JSON format."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3,
                max_tokens=500,
            )

            response_text = completion.choices[0].message.content
            parsed = self.parse_response(response_text)

            return LLMResponse(
                classification=parsed["classification"],
                mitre_tactic=parsed["mitre_tactic"],
                mitre_technique=parsed["mitre_technique"],
                risk_score=parsed["risk_score"],
                reasoning=parsed["reasoning"],
                recommended_action=parsed["recommended_action"],
                raw_response=response_text,
            )

        except Exception as e:
            # Fallback — risk_score 50 is CONTAIN band (WATCH_MAX=49, CONTAIN starts at 50)
            return LLMResponse(
                classification="SUSPICIOUS",
                mitre_tactic="Unknown",
                mitre_technique="Unknown",
                risk_score=50,  # CONTAIN band — safe fallback
                reasoning=f"LLM call failed, falling back to ML-only scoring. Error: {e}",
                recommended_action="ALERT",
                raw_response=None,
                validation_error=str(e),
            )