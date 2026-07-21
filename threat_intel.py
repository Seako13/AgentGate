"""
AgentGate — Threat Intelligence Integration (Phase 3)
"""

from datetime import datetime, timedelta
from dataclasses import dataclass
from config import config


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
        if ip in self._cache:
            result, timestamp = self._cache[ip]
            if datetime.now() - timestamp < timedelta(hours=config.THREAT_INTEL_CACHE_TTL_HOURS):
                result.cache_hit = True
                return result

        mock = self._mock_data.get(ip)
        if mock:
            result = ThreatIntelResult(
                known_malicious=mock["known_malicious"],
                feed_used="mock",
                cache_hit=False,
                raw_data={"mock": True},
            )
        else:
            result = ThreatIntelResult(
                known_malicious=False,
                feed_used=None,
                cache_hit=False,
                raw_data={},
            )

        self._cache[ip] = (result, datetime.now())
        return result

    def clear_cache(self):
        self._cache.clear()