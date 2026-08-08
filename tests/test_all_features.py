"""
AgentGate — Complete Feature Test Suite (Authenticated)
Runs all test scenarios and prints summary results
"""

import requests
import time
import json

BASE_URL = "https://agentgate-ma1m.onrender.com"
TEST_USER = "testuser"
TEST_PASSWORD = "TestPass123!@#"

# ── Login ──
def login():
    response = requests.post(
        f"{BASE_URL}/api/login",
        json={"username": TEST_USER, "password": TEST_PASSWORD}
    )
    if response.status_code == 200 and response.json().get('success'):
        return response.cookies
    return None

def run_test(name, logs, expected, cookies):
    print(f"\n{'='*60}")
    print(f"🧪 {name}")
    print(f"Expected: {expected}")
    print('-'*40)
    
    results = []
    for log in logs:
        try:
            response = requests.post(
                f"{BASE_URL}/api/process_log",
                json={"log_line": log},
                cookies=cookies
            )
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

# ── Main ──
print("="*60)
print("🔐 Logging in to AgentGate...")
print("="*60)

cookies = login()
if not cookies:
    print("❌ Login failed! Check credentials.")
    exit(1)
print("✅ Login successful!")

print("\n" + "="*60)
print("🧪 Running All Feature Tests...")
print("="*60)

# ── Test 1: Single Login ──
run_test(
    "Single Failed Login",
    ["Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.99 port 22 ssh2"],
    "Risk 5, Band INFORMATIONAL, LOG_ONLY",
    cookies
)

# ── Test 2: Watch Band ──
run_test(
    "Watch Band (5 logins)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.100 port 22 ssh2",
        "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
    ],
    "Risk 25, Band WATCH, ALERT_ONLY",
    cookies
)

# ── Test 3: Brute Force ──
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
    "Risk 40+, Band CONTAIN, BLOCK_OR_REVOKE",
    cookies
)

# ── Test 4: Coordinated Attack ──
run_test(
    "Coordinated Attack (SSH + Port Scan + SQLi)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.200 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
        "10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.200 - - [15/Jun/2026:14:32:21 +0000] \"GET /wp-admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.200 - - [15/Jun/2026:14:32:26 +0000] \"GET /config HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.200 - - [15/Jun/2026:14:32:31 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
    ],
    "Risk 100+, Band CRITICAL, HONEYPOT",
    cookies
)

# ── Test 5: Known Malicious ──
run_test(
    "Known Malicious IP",
    ["Jun 15 14:32:01 server sshd[1234]: Failed password for root from 185.130.5.253 port 22 ssh2"],
    "Known Malicious flag, Band CONTAIN (floor 50)",
    cookies
)

# ── Test 6: Multiple IPs ──
run_test(
    "Multiple IPs (No Correlation)",
    [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.50 port 22 ssh2",
        "10.10.10.60 - - [15/Jun/2026:14:32:06 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.70 - - [15/Jun/2026:14:32:11 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
    ],
    "Individual scores, no correlation",
    cookies
)

# ── Test 7: Critical Band ──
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
    "Risk 80+, Band CRITICAL, ISOLATE_OR_HONEYPOT",
    cookies
)

print("\n" + "="*60)
print("✅ All tests completed! Check your dashboard at:")
print(f"   {BASE_URL}/pages/dashboard.html")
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