"""
AgentGate — Complete Feature Test Suite
Runs all test scenarios and prints summary results
"""

import requests
import time
import json
import sys

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

def run_test(name, logs, expected):
    print(f"\n{'='*60}")
    print(f"🧪 {name}")
    print(f"Expected: {expected}")
    print('-'*40)
    
    results = []
    for log in logs:
        try:
            response = requests.post(URL, json={"log_line": log})
            data = response.json()
            results.append(data)
            time.sleep(0.3)
        except Exception as e:
            print(f"❌ Error: {e}")
            results.append({"error": str(e)})
    
    if results and results[-1] and 'error' not in results[-1]:
        last = results[-1]
        print(f"✅ Final Result:")
        print(f"   IP: {last.get('event', {}).get('source_ip', 'N/A')}")
        print(f"   Risk Score: {last.get('correlation_score', 'N/A')}")
        print(f"   Band: {last.get('band', 'N/A')}")
        print(f"   Action: {last.get('action', 'N/A')}")
        print(f"   Known Malicious: {last.get('known_malicious', 'N/A')}")
        if last.get('honeypot_reason') and last.get('honeypot_reason') != 'Not applicable':
            print(f"   Honeypot: {last.get('honeypot_reason')[:60]}...")
        if last.get('llm_reasoning'):
            print(f"   LLM: {last.get('llm_reasoning')[:60]}...")
    elif results and results[-1] and 'error' in results[-1]:
        print(f"❌ Error: {results[-1].get('error')}")
    return results

def run_quick_scan(logs, description):
    """Quick scan for testing specific scenarios."""
    print(f"\n=== {description} ===")
    for log in logs:
        try:
            response = requests.post(URL, json={"log_line": log})
            data = response.json()
            print(f"IP: {data.get('event', {}).get('source_ip', 'N/A')} | Risk: {data.get('correlation_score', 'N/A')} | Band: {data.get('band', 'N/A')} | Action: {data.get('action', 'N/A')}")
            time.sleep(0.3)
        except Exception as e:
            print(f"❌ Error: {e}")

# ── Test 1: Single Login (10.10.10.99) ──────────────────────────────────
run_test(
    "Single Failed Login",
    ["Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.99 port 22 ssh2"],
    "Risk 5, Band INFORMATIONAL, LOG_ONLY"
)

# ── Test 2: Watch Band (10.10.10.100) ────────────────────────────────────
run_test(
    "Watch Band (5 logins)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
    ],
    "Risk 25, Band WATCH, ALERT_ONLY"
)

# ── Test 3: Brute Force (10.10.10.101) ──────────────────────────────────
run_test(
    "SSH Brute Force (10 logins)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:26 server sshd[1234]: Failed password for admin from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:31 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:36 server sshd[1234]: Failed password for test from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:41 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:46 server sshd[1234]: Failed password for deploy from 10.10.10.101 port 22 ssh2",
    ],
    "Risk 40+, Band CONTAIN, BLOCK_OR_REVOKE"
)

# ── Test 4: Coordinated Attack (10.10.10.200) ────────────────────────────
run_test(
    "Coordinated Attack (SSH + Port Scan + SQLi)",
    [
        # SSH Brute Force from 10.10.10.200
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.200 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
        # Port Scan from same IP — includes nmap for parser detection
        "10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.200 - - [15/Jun/2026:14:32:21 +0000] \"GET /wp-admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.200 - - [15/Jun/2026:14:32:26 +0000] \"GET /config HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        # SQL Injection from same IP
        "10.10.10.200 - - [15/Jun/2026:14:32:31 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
    ],
    "Risk 100+, Band CRITICAL, HONEYPOT"
)

# ── Test 5: Known Malicious (185.130.5.253) ──────────────────────────────
run_test(
    "Known Malicious IP",
    ["Jun 15 14:32:01 server sshd[1234]: Failed password for root from 185.130.5.253 port 22 ssh2"],
    "Known Malicious flag, Band CONTAIN (floor 50)"
)

# ── Test 6: Multiple IPs (No Correlation) ───────────────────────────────
run_test(
    "Multiple IPs (No Correlation)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.50 port 22 ssh2",
        "10.10.10.60 - - [15/Jun/2026:14:32:06 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.70 - - [15/Jun/2026:14:32:11 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
    ],
    "Individual scores, no correlation"
)

# ── Test 7: Critical Band (10.10.10.250) ─────────────────────────────────
run_test(
    "Critical Band (15 logins)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:26 server sshd[1234]: Failed password for admin from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:31 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:36 server sshd[1234]: Failed password for test from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:41 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:46 server sshd[1234]: Failed password for deploy from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:51 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:32:56 server sshd[1234]: Failed password for admin from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:33:01 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:33:06 server sshd[1234]: Failed password for ubuntu from 10.10.10.250 port 22 ssh2",
        "Jun 15 14:33:11 server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2",
    ],
    "Risk 80+, Band CRITICAL, ISOLATE_OR_HONEYPOT"
)

print("\n" + "="*60)
print("✅ All tests completed! Check your dashboard at:")
print("   https://agentgate-ma1m.onrender.com/pages/dashboard.html")
print("")
print("📊 Summary of IPs used:")
print("   - 10.10.10.99   → Single login (Informational)")
print("   - 10.10.10.100  → 5 logins (Watch)")
print("   - 10.10.10.101  → 10 logins (Contain)")
print("   - 10.10.10.200  → Coordinated attack (Critical + Honeypot)")
print("   - 185.130.5.253 → Known malicious (Contain floor)")
print("   - 10.10.10.50   → Mixed (No correlation)")
print("   - 10.10.10.60   → Mixed (No correlation)")
print("   - 10.10.10.70   → Mixed (No correlation)")
print("   - 10.10.10.250  → 15 logins (Critical)")
print("="*60)