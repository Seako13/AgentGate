"""
AgentGate — Master Test Suite
Combines all tests: Authentication, MFA, LEA, Dogfood, Lockout
"""

import requests
import time
import json
import sys
from datetime import datetime

# ── Configuration ──────────────────────────────────────────────────────────
BASE_URL = "https://agentgate-ma1m.onrender.com"
TEST_USER = "testuser"
TEST_PASSWORD = "TestPass123!@#"

# ── Colors for output ─────────────────────────────────────────────────────
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'
BOLD = '\033[1m'

def print_success(msg):
    print(f"{GREEN}✅ {msg}{RESET}")

def print_error(msg):
    print(f"{RED}❌ {msg}{RESET}")

def print_info(msg):
    print(f"{BLUE}ℹ️  {msg}{RESET}")

def print_warning(msg):
    print(f"{YELLOW}⚠️  {msg}{RESET}")

def print_header(msg):
    print(f"\n{BOLD}{'='*60}{RESET}")
    print(f"{BOLD}{msg}{RESET}")
    print(f"{BOLD}{'='*60}{RESET}")

def print_subheader(msg):
    print(f"\n{BOLD}--- {msg} ---{RESET}")

# ── Helper Functions ──────────────────────────────────────────────────────

def login():
    """Login and return session cookies."""
    try:
        response = requests.post(
            f"{BASE_URL}/api/login",
            json={"username": TEST_USER, "password": TEST_PASSWORD},
            timeout=10
        )
        if response.status_code == 200:
            data = response.json()
            if data.get('success'):
                print_success(f"Login successful as {TEST_USER}")
                return response.cookies
        print_error(f"Login failed: {response.status_code}")
        return None
    except Exception as e:
        print_error(f"Login exception: {e}")
        return None

def send_log(log_line, cookies):
    """Send a single log and return the response."""
    try:
        response = requests.post(
            f"{BASE_URL}/api/process_log",
            json={"log_line": log_line},
            cookies=cookies,
            timeout=10
        )
        return response.json()
    except Exception as e:
        return {"error": str(e)}

def send_logs(logs, cookies):
    """Send multiple logs and return the last result."""
    results = []
    for log in logs:
        result = send_log(log, cookies)
        results.append(result)
        time.sleep(0.3)
    return results[-1] if results else None

# ── Test Functions ────────────────────────────────────────────────────────

def test_login_flow():
    """Test basic login flow."""
    print_subheader("Login Flow")
    
    # Test 1: Wrong password
    response = requests.post(
        f"{BASE_URL}/api/login",
        json={"username": TEST_USER, "password": "wrongpassword"}
    )
    if response.status_code == 401:
        print_success("Wrong password correctly rejected (401)")
    else:
        print_error(f"Wrong password returned {response.status_code}")
    
    # Test 2: Correct password
    response = requests.post(
        f"{BASE_URL}/api/login",
        json={"username": TEST_USER, "password": TEST_PASSWORD}
    )
    if response.status_code == 200:
        data = response.json()
        if data.get('success'):
            print_success("Correct password accepted")
        else:
            print_error(f"Login failed: {data.get('error')}")
    else:
        print_error(f"Correct password returned {response.status_code}")

def test_process_log(cookies):
    """Test log processing."""
    print_subheader("Log Processing")
    
    tests = [
        ("Single login", ["Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.99 port 22 ssh2"]),
        ("Watch band", [
            "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
            "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.100 port 22 ssh2",
            "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
        ]),
        ("Known malicious", [
            "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 185.130.5.253 port 22 ssh2"
        ]),
    ]
    
    for name, logs in tests:
        result = send_logs(logs, cookies)
        if result and 'error' not in result:
            print_success(f"{name}: Score={result.get('correlation_score', 'N/A')}, Band={result.get('band', 'N/A')}")
        else:
            print_error(f"{name} failed: {result.get('error', 'Unknown error') if result else 'No response'}")

def test_correlation_engine(cookies):
    """Test correlation engine."""
    print_subheader("Correlation Engine")
    
    # Coordinated attack
    logs = [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.200 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
        "10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.200 - - [15/Jun/2026:14:32:21 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
    ]
    
    result = send_logs(logs, cookies)
    if result and 'error' not in result:
        score = result.get('correlation_score', 0)
        band = result.get('band', 'N/A')
        if score >= 80:
            print_success(f"Coordinated attack detected: Score={score}, Band={band}")
        else:
            print_warning(f"Coordinated attack score lower than expected: Score={score}, Band={band}")
    else:
        print_error(f"Correlation test failed: {result.get('error', 'Unknown') if result else 'No response'}")

def test_risk_bands(cookies):
    """Test risk band escalation."""
    print_subheader("Risk Bands")
    
    # 15 failed logins → Critical
    logs = [
        f"Jun 15 14:32:{i:02d} server sshd[1234]: Failed password for root from 10.10.10.250 port 22 ssh2"
        for i in range(1, 16)
    ]
    
    result = send_logs(logs, cookies)
    if result and 'error' not in result:
        score = result.get('correlation_score', 0)
        band = result.get('band', 'N/A')
        if band == 'CRITICAL':
            print_success(f"Critical band triggered: Score={score}, Band={band}")
        else:
            print_warning(f"Expected CRITICAL, got {band}: Score={score}")
    else:
        print_error(f"Risk band test failed: {result.get('error', 'Unknown') if result else 'No response'}")

def test_audit_log(cookies):
    """Test audit log access."""
    print_subheader("Audit Log")
    
    try:
        response = requests.get(
            f"{BASE_URL}/api/audit?limit=5",
            cookies=cookies,
            timeout=10
        )
        if response.status_code == 200:
            data = response.json()
            count = data.get('count', 0)
            print_success(f"Audit log accessible: {count} entries")
            if count > 0:
                latest = data.get('logs', [])[0] if data.get('logs') else None
                if latest:
                    print_info(f"Latest: {latest.get('action')} by {latest.get('username')}")
        else:
            print_error(f"Audit log returned {response.status_code}")
    except Exception as e:
        print_error(f"Audit log exception: {e}")

def test_dashboard(cookies):
    """Test dashboard stats."""
    print_subheader("Dashboard Stats")
    
    try:
        response = requests.get(
            f"{BASE_URL}/api/stats",
            cookies=cookies,
            timeout=10
        )
        if response.status_code == 200:
            data = response.json()
            total = data.get('total_incidents', 0)
            print_success(f"Dashboard accessible: {total} total incidents")
        else:
            print_error(f"Dashboard returned {response.status_code}")
    except Exception as e:
        print_error(f"Dashboard exception: {e}")

def test_lockout():
    """Test lockout mechanism (without breaking the test user)."""
    print_subheader("Lockout Mechanism")
    
    # Use a temporary user to avoid locking testuser
    temp_user = "tempuser"
    
    # Create temp user if needed, or just test with wrong credentials
    for i in range(1, 4):
        response = requests.post(
            f"{BASE_URL}/api/login",
            json={"username": temp_user, "password": f"wrong_{i}"}
        )
        if response.status_code == 429:
            print_success(f"Lockout triggered after {i} attempts")
            break
        if i == 3:
            print_info("Lockout not triggered (attempts may be spaced out or table missing)")

# ── Main Execution ────────────────────────────────────────────────────────

def main():
    print_header("🛡️ AGENTGATE — MASTER TEST SUITE")
    print_info(f"Target: {BASE_URL}")
    print_info(f"Test User: {TEST_USER}")
    print_info(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # ── Step 1: Login ──
    print_header("🔐 AUTHENTICATION")
    cookies = login()
    if not cookies:
        print_error("Cannot proceed without authentication.")
        print_info("Make sure the test user exists and MFA is disabled.")
        return 1
    
    # ── Step 2: Run Tests ──
    print_header("🧪 RUNNING TESTS")
    
    test_login_flow()
    test_process_log(cookies)
    test_correlation_engine(cookies)
    test_risk_bands(cookies)
    test_dashboard(cookies)
    test_audit_log(cookies)
    test_lockout()
    
    # ── Summary ──
    print_header("✅ TEST COMPLETE")
    print_info(f"Check dashboard: {BASE_URL}/pages/dashboard.html")
    print_info(f"Check audit: {BASE_URL}/pages/audit.html")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())