"""
AgentGate — Dogfood & Correlation Test Suite
Tests: Failed login → correlation engine, dogfood incidents
"""

import requests
import time

BASE_URL = "https://agentgate-ma1m.onrender.com"
TEST_USER = "testuser"
TEST_PASSWORD = "TestPass123!@#"

def test_failed_login(username, password):
    """Send a failed login attempt."""
    response = requests.post(
        f"{BASE_URL}/api/login",
        json={"username": username, "password": password}
    )
    return response

def test_get_stats(cookies=None):
    """Get incident stats."""
    response = requests.get(
        f"{BASE_URL}/api/stats",
        cookies=cookies
    )
    return response

def test_get_audit(cookies=None):
    """Get audit logs."""
    response = requests.get(
        f"{BASE_URL}/api/audit?limit=20",
        cookies=cookies
    )
    return response

# ── Login to get cookies ──
def login(username, password):
    response = requests.post(
        f"{BASE_URL}/api/login",
        json={"username": username, "password": password}
    )
    return response.cookies

print("="*60)
print("🍽️ Dogfood & Correlation Test Suite")
print("="*60)

# ── Login as Admin ──
print("\n📋 Logging in to get cookies...")
cookies = login("admin", "Admin123!@#")
if not cookies:
    print("❌ Login failed!")
    exit(1)
print("✅ Login successful!")

# ── Get initial incident count ──
print("\n📋 Getting initial incident count...")
stats = test_get_stats(cookies)
initial_incidents = stats.json().get('total_incidents', 0)
print(f"   Initial incidents: {initial_incidents}")

# ── Test: Trigger dogfood (3 failed logins) ──
print("\n📋 Triggering dogfood (3 failed login attempts)...")
for i in range(1, 4):
    response = test_failed_login(TEST_USER, f"wrongpassword_{i}")
    print(f"   Attempt {i}: Status {response.status_code}")
    time.sleep(0.5)

# ── Check new incidents ──
print("\n📋 Checking for dogfood incidents...")
time.sleep(1)  # Wait for processing
stats = test_get_stats(cookies)
new_incidents = stats.json().get('total_incidents', 0)
print(f"   New incident count: {new_incidents}")
print(f"   New incidents created: {new_incidents - initial_incidents}")

# ── Check audit logs for dogfood entries ──
print("\n📋 Checking audit logs for DOGFOOD entries...")
audit = test_get_audit(cookies)
logs = audit.json().get('logs', [])
dogfood_entries = [log for log in logs if log.get('action') == 'DOGFOOD_LOGIN_BRUTE_FORCE']
print(f"   Dogfood entries found: {len(dogfood_entries)}")
if dogfood_entries:
    print(f"   Latest dogfood incident: {dogfood_entries[0].get('target')} from {dogfood_entries[0].get('ip_address')}")

# ── Check MITRE mapping ──
print("\n📋 Checking MITRE mapping...")
mitre_incidents = [log for log in logs if log.get('action') == 'PROCESS_LOG' and 'T1110' in str(log.get('details', {}))]
print(f"   T1110 (Brute Force) incidents: {len(mitre_incidents)}")

print("\n" + "="*60)
print("✅ Dogfood Tests Complete!")
print("="*60)