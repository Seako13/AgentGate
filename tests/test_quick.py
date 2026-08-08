"""
AgentGate — Quick Test Scan (Authenticated)
"""

import requests
import time

BASE_URL = "https://agentgate-ma1m.onrender.com"
TEST_USER = "testuser"
TEST_PASSWORD = "TestPass123!@#"

# ── Step 1: Login ──
def login():
    """Login and return session cookies."""
    response = requests.post(
        f"{BASE_URL}/api/login",
        json={"username": TEST_USER, "password": TEST_PASSWORD}
    )
    if response.status_code == 200:
        data = response.json()
        if data.get('success'):
            print("✅ Login successful!")
            return response.cookies
    print(f"❌ Login failed: {response.status_code} - {response.text}")
    return None

def send_logs(logs, description, cookies):
    """Send logs with authentication."""
    print(f"\n=== {description} ===")
    for log in logs:
        try:
            response = requests.post(
                f"{BASE_URL}/api/process_log",
                json={"log_line": log},
                cookies=cookies
            )
            data = response.json()
            if 'error' in data:
                print(f"❌ Error: {data.get('error')}")
            else:
                print(f"IP: {data.get('event', {}).get('source_ip', 'N/A')} | Risk: {data.get('correlation_score', 'N/A')} | Band: {data.get('band', 'N/A')} | Action: {data.get('action', 'N/A')}")
            time.sleep(0.5)
        except Exception as e:
            print(f"❌ Exception: {e}")

# ── Step 2: Login ──
print("="*60)
print("🔐 Logging in to AgentGate...")
print("="*60)

cookies = login()
if not cookies:
    print("❌ Cannot proceed without authentication.")
    exit(1)

# ── Step 3: Run Tests ──
print("\n" + "="*60)
print("🧪 Running Test Suite...")
print("="*60)

# Test 1: Single Failed Login
send_logs([
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.99 port 22 ssh2"
], "Test 1: Single Failed Login (Low Risk)", cookies)

# Test 2: Watch Band
send_logs([
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
], "Test 2: Watch Band (5 failed logins)", cookies)

# Test 3: Contain Band
send_logs([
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
], "Test 3: Contain Band (10 failed logins)", cookies)

# Test 4: Coordinated Attack
send_logs([
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
    "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.200 port 22 ssh2",
    "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
    "10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    "10.10.10.200 - - [15/Jun/2026:14:32:21 +0000] \"GET /wp-admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    "10.10.10.200 - - [15/Jun/2026:14:32:26 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
], "Test 4: Coordinated Attack", cookies)

# Test 5: Known Malicious
send_logs([
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 185.130.5.253 port 22 ssh2"
], "Test 5: Known Malicious IP", cookies)

print("\n" + "="*60)
print("✅ All tests completed! Check your dashboard:")
print(f"   {BASE_URL}/pages/dashboard.html")
print("="*60)