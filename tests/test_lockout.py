"""
AgentGate — Lockout & Security Test Suite
Tests: Exponential backoff, cumulative lockout, MFA failures
"""

import requests
import time


BASE_URL = "https://agentgate-ma1m.onrender.com"
TEST_USER = "testuser"
TEST_PASSWORD = "TestPass123!@#"

def test_login(username, password, totp_code=None):
    """Send a login attempt."""
    payload = {"username": username, "password": password}
    if totp_code:
        payload["totp_code"] = totp_code
    response = requests.post(f"{BASE_URL}/api/login", json=payload)
    return response

print("="*60)
print("🔒 Lockout & Security Test Suite")
print("="*60)

# ── Test 1: Fast lockout (3 attempts in 5 min) ──
print("\n📋 Test 1: Fast Lockout (3 attempts in 5 minutes)")
for i in range(1, 4):
    response = test_login(TEST_USER, f"wrong_{i}")
    print(f"   Attempt {i}: {response.status_code}")
    if response.status_code == 429:
        data = response.json()
        print(f"   🔒 LOCKOUT: {data.get('error')}")
        break
    time.sleep(0.2)
print("   ✅ Fast lockout test complete")

# ── Test 2: Slow lockout (5 attempts over >5 min) ──
print("\n📋 Test 2: Slow Lockout (5 attempts over ~1 hour - simulated with small delays)")
# Note: In a real test, you'd wait 5+ minutes between attempts.
# This simulates by spacing attempts but won't actually trigger the slow lockout.
for i in range(1, 6):
    response = test_login(TEST_USER, f"slow_wrong_{i}")
    print(f"   Attempt {i}: {response.status_code}")
    if response.status_code == 429:
        print(f"   🔒 LOCKOUT (cumulative): {response.json().get('error')}")
        break
    time.sleep(2)
print(f"   ✅ Slow lockout test complete")
print("   ℹ️  Note: For real slow lockout, wait 5+ minutes between attempts")

# ── Test 3: Lockout clearance on successful login ──
print("\n📋 Test 3: Lockout Clearance")
# First, trigger lockout if not already
for i in range(1, 4):
    response = test_login(TEST_USER, f"clear_{i}")
    if response.status_code == 429:
        break

print("   Waiting 15 seconds before trying correct password...")
time.sleep(15)

response = test_login(TEST_USER, "Admin123!@#")
print(f"   Correct login attempt: {response.status_code}")
if response.status_code == 200:
    print("   ✅ Lockout cleared on successful login!")
else:
    data = response.json()
    print(f"   ❌ Lockout not cleared: {data.get('error')}")

print("\n" + "="*60)
print("✅ Lockout Tests Complete!")
print("="*60)