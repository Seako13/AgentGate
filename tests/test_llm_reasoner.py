"""
Tests for llm_reasoner.py
"""

import os
from src.llm_reasoner import LLMReasoner, LLMResponse


def test_llm_reasoner_initialization():
    """Test that the LLMReasoner initializes with the API key."""
    try:
        reasoner = LLMReasoner()
        assert reasoner.api_key is not None
        print("✅ LLMReasoner initialized successfully")
    except ValueError as e:
        print(f"❌ Failed: {e}")


def test_llm_reasoner_build_prompt():
    """Test that the prompt is built correctly."""
    reasoner = LLMReasoner()
    event_data = {
        "source_ip": "10.10.10.5",
        "event_type": "SSH_BRUTE_FORCE",
        "risk_score": 172.5,
        "events": [
            {"type": "SSH_BRUTE_FORCE", "severity": 40},
            {"type": "PORT_SCAN", "severity": 30},
            {"type": "SQL_INJECTION", "severity": 45},
        ]
    }
    prompt = reasoner.build_prompt(event_data)
    assert "SSH_BRUTE_FORCE" in prompt
    assert "10.10.10.5" in prompt
    print("✅ Prompt built successfully")


def test_llm_reasoner_parse_response_valid():
    """Test parsing a valid LLM response."""
    reasoner = LLMReasoner()
    response_text = """
    {
        "classification": "MALICIOUS",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "risk_score": 95,
        "reasoning": "This is a coordinated attack with SSH brute force and port scanning.",
        "recommended_action": "BLOCK_IP"
    }
    """
    parsed = reasoner.parse_response(response_text)
    assert parsed["classification"] == "MALICIOUS"
    assert parsed["mitre_technique"] == "T1110"
    assert parsed["risk_score"] == 95
    print("✅ Valid response parsed correctly")


def test_llm_reasoner_parse_response_invalid():
    """Test parsing an invalid LLM response."""
    reasoner = LLMReasoner()
    response_text = "This is not JSON"
    try:
        reasoner.parse_response(response_text)
        assert False, "Should have raised ValueError"
    except ValueError:
        print("✅ Invalid response correctly raised ValueError")