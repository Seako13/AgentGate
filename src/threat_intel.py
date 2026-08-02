"""
AgentGate — Threat Intelligence Integration (Phase 3)
"""

import os
import requests
from datetime import datetime, timedelta
from dataclasses import dataclass
from .config import config


@dataclass
class ThreatIntelResult:
    known_malicious: bool
    feed_used: str
    cache_hit: bool
    raw_data: dict = None
    error: str = None


class ThreatIntel:
    def __init__(self):
        self._cache = {}
        self._mock_data = {
            "10.10.10.5": {"known_malicious": True},
            "10.10.10.10": {"known_malicious": True},
            "10.10.10.20": {"known_malicious": True},
            "185.130.5.253": {"known_malicious": True},
            "45.33.32.156": {"known_malicious": True},
            "8.8.8.8": {"known_malicious": False},
            "1.1.1.1": {"known_malicious": False},
        }

    def lookup(self, ip: str) -> ThreatIntelResult:
        # Check cache first
        if ip in self._cache:
            result, timestamp = self._cache[ip]
            if datetime.now() - timestamp < timedelta(hours=config.THREAT_INTEL_CACHE_TTL_HOURS):
                result.cache_hit = True
                return result
        
        # Try AbuseIPDB
        try:
            api_key = os.environ.get('ABUSEIPDB_API_KEY')
            if api_key:
                url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}"
                headers = {'Key': api_key, 'Accept': 'application/json'}
                response = requests.get(url, headers=headers, timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    abuse_score = data.get('data', {}).get('abuseConfidenceScore', 0)
                    known_malicious = abuse_score >= 50
                    result = ThreatIntelResult(
                        known_malicious=known_malicious,
                        feed_used='abuseipdb',
                        cache_hit=False,
                        raw_data=data
                    )
                    self._cache[ip] = (result, datetime.now())
                    return result
        except Exception:
            pass
        
        # Fallback to mock
        mock = self._mock_data.get(ip)
        if mock:
            result = ThreatIntelResult(mock["known_malicious"], "mock", False, {"mock": True})
        else:
            result = ThreatIntelResult(False, None, False, {})
        
        self._cache[ip] = (result, datetime.now())
        return result

    def clear_cache(self):
        self._cache.clear()