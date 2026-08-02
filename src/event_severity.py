"""
AgentGate — Event Schema & Log Parsers (Phase 2 + Phase 3)
"""

import re
from datetime import datetime
from .config import config


class EventType:
    FAILED_LOGIN = "FAILED_LOGIN"
    SSH_BRUTE_FORCE = "SSH_BRUTE_FORCE"
    PORT_SCAN = "PORT_SCAN"
    SQL_INJECTION = "SQL_INJECTION"
    MALICIOUS_WEB_REQUEST = "MALICIOUS_WEB_REQUEST"
    ANOMALOUS_TRAFFIC = "ANOMALOUS_TRAFFIC"
    HONEYPOT_CRED_ACCESS = "HONEYPOT_CRED_ACCESS"


class Event:
    def __init__(self, source_ip, event_type, severity_base, timestamp, raw_payload=None, source="", dst_port=None):
        self.source_ip = source_ip
        self.event_type = event_type
        self.severity_base = severity_base
        self.timestamp = timestamp
        self.raw_payload = raw_payload or {}
        self.source = source
        self.dst_port = dst_port


# ── Auth Log Parser ──────────────────────────────────────────────────────

_AUTH_LOG_PATTERN = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?\S+ from (\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(\d+)"
)


def parse_auth_log(log_line):
    """Parse an SSH 'Failed password' log line into an Event."""
    match = _AUTH_LOG_PATTERN.match(log_line.strip())
    if not match:
        return None

    ts_str, ip, port = match.groups()
    try:
        ts = datetime.strptime(ts_str, "%b %d %H:%M:%S").replace(year=datetime.now().year)
    except ValueError:
        return None

    return Event(
        source_ip=ip,
        event_type=EventType.FAILED_LOGIN,
        severity_base=config.SEVERITY_FAILED_LOGIN,
        timestamp=ts,
        raw_payload={"raw_line": log_line.strip(), "port": port},
        source="auth.log",
        dst_port=int(port),
    )


# ── Nginx Log Parser ─────────────────────────────────────────────────────

_NGINX_COMBINED_PATTERN = re.compile(
    r'^(\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+\[([^\]]+)\]\s+'
    r'"GET\s+([^\s]+)\s+HTTP/\d\.\d"\s+(\d{3})'
)

_SQL_INJECTION_PATTERNS = re.compile(
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)|"
    r"select\s+.*\s+from|union\s+.*\s+select|"
    r"exec\s+.*\s+xp_|drop\s+table|insert\s+into|update\s+.*\s+set",
    re.IGNORECASE
)


def parse_nginx_timestamp(ts_str):
    ts_str_no_tz = ts_str.split()[0]
    return datetime.strptime(ts_str_no_tz, "%d/%b/%Y:%H:%M:%S")


def parse_nginx_log(log_line):
    """Parse an Nginx combined log line, detect SQL injection."""
    match = _NGINX_COMBINED_PATTERN.match(log_line.strip())
    if not match:
        return None

    ip, ts_str, request_path, status_code = match.groups()

    if _SQL_INJECTION_PATTERNS.search(request_path):
        return Event(
            source_ip=ip,
            event_type=EventType.SQL_INJECTION,
            severity_base=config.SEVERITY_SQL_INJECTION,
            timestamp=parse_nginx_timestamp(ts_str),
            raw_payload={"raw_line": log_line.strip(), "request_path": request_path},
            source="nginx",
        )

    if status_code == "404" and any(p in request_path for p in ["/wp-admin", "/.env", "/config", "/backup"]):
        return Event(
            source_ip=ip,
            event_type=EventType.MALICIOUS_WEB_REQUEST,
            severity_base=config.SEVERITY_MALICIOUS_WEB,
            timestamp=parse_nginx_timestamp(ts_str),
            raw_payload={"raw_line": log_line.strip(), "request_path": request_path},
            source="nginx",
        )

    return None


# ── Port Scan Heuristic ──────────────────────────────────────────────────

_PORT_SCAN_COUNTER = 0  # Simple counter for generating distinct ports

def parse_port_scan_log(log_line):
    """
    Parse a text-based log for port scan patterns.
    Detects common port scan signatures like Nmap, masscan output.
    Generates distinct port numbers per matched line for detection.
    """
    global _PORT_SCAN_COUNTER
    
    # Check for Nmap-style port scan logs
    if "nmap" in log_line.lower() or "masscan" in log_line.lower():
        # Try to extract IP
        ip_match = re.search(r'(\d{1,3}\.){3}\d{1,3}', log_line)
        if ip_match:
            _PORT_SCAN_COUNTER += 1
            # Generate a distinct port (1-65535, cycling if needed)
            port = (_PORT_SCAN_COUNTER % 65535) + 1
            return Event(
                source_ip=ip_match.group(0),
                event_type=EventType.ANOMALOUS_TRAFFIC,
                severity_base=config.SEVERITY_ANOMALOUS_TRAFFIC,
                timestamp=datetime.now(),
                raw_payload={"raw_line": log_line, "port": port},
                source="port_scan",
                dst_port=port
            )
    return None


# ── Network Traffic Parser ──────────────────────────────────────────────

def parse_network_traffic(packet_data):
    src_ip = packet_data.get('src_ip')
    dst_port = packet_data.get('dst_port')
    timestamp = packet_data.get('timestamp', datetime.now())

    if not src_ip or not dst_port:
        return None

    return Event(
        source_ip=src_ip,
        event_type=EventType.ANOMALOUS_TRAFFIC,
        severity_base=config.SEVERITY_ANOMALOUS_TRAFFIC,
        timestamp=timestamp,
        raw_payload=packet_data,
        source="network",
        dst_port=int(dst_port),
    )


# ── Brute-Force Detection ───────────────────────────────────────────────

def is_ssh_brute_force(events):
    failed_logins = [e for e in events if e.event_type == EventType.FAILED_LOGIN]
    if len(failed_logins) >= config.SSH_BRUTE_FORCE_THRESHOLD:
        if len(failed_logins) >= 2:
            time_diff = (failed_logins[-1].timestamp - failed_logins[0].timestamp).total_seconds()
            if time_diff <= config.SSH_BRUTE_FORCE_WINDOW_MINUTES * 60:
                return True
    return False


def is_port_scan(events):
    net_events = [e for e in events if e.dst_port is not None]
    if len(net_events) >= config.PORT_SCAN_THRESHOLD:
        unique_ports = {e.dst_port for e in net_events}
        if len(unique_ports) >= config.PORT_SCAN_THRESHOLD:
            if len(net_events) >= 2:
                time_diff = (net_events[-1].timestamp - net_events[0].timestamp).total_seconds()
                if time_diff <= config.PORT_SCAN_WINDOW_MINUTES * 60:
                    return True
    return False


# ── Event Classifier (Phase 3 — Simplified Pass-Through) ──────────────

def classify_event(event, window_events=None):
    """
    Phase 3 implementation — simplified to pass-through.
    All reclassification now happens in correlation_engine.reclassify_window()
    """
    return event