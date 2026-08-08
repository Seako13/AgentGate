"""
AgentGate — MFA & Authentication Test Suite
Tests: Login, MFA, Lockout, Break Glass
"""

import requests
import json
import time

BASE_URL = "https://agentgate-ma1m.onrender.com"
API_KEY = "omy3UBeG4LWvQ4-VC5TMH6Oeavzvc3fGyM8anhtE60M"  # Replace with your actual API key

def test_login(username, password, totp_code=None, backup_code=None):
    """Test login with optional MFA."""
    url = f"{BASE_URL}/api/login"
    payload = {"username": username, "password": password}
    if totp_code:
        payload["totp_code"] = totp_code
    if backup_code:
        payload["backup_code"] = backup_code
    
    response = requests.post(url, json=payload)
    return response

def test_mfa_setup(username):
    """Test MFA setup (requires Super Admin)."""
    url = f"{BASE_URL}/api/setup_user_mfa/{username}"
    headers = {"X-API-Key": API_KEY}
    response = requests.get(url, headers=headers)
    return response

def test_break_glass(username, break_code):
    """Test break-glass MFA recovery."""
    url = f"{BASE_URL}/api/break-glass"
    payload = {"username": username, "break_glass_code": break_code}
    response = requests.post(url, json=payload)
    return response

print("="*60)
print("🧪 MFA & Authentication Test Suite")
print("="*60)

# ── Test 1: Failed Login (No MFA) ──
print("\n📋 Test 1: Failed Login")
response = test_login("admin", "wrongpassword")
print(f"   Status: {response.status_code}")
print(f"   Response: {response.json()}")

# ── Test 2: Successful Login (No MFA Required) ──
print("\n📋 Test 2: Successful Login (No MFA)")
response = test_login("admin", "Admin123!@#")
print(f"   Status: {response.status_code}")
data = response.json()
if data.get('success'):
    print(f"   ✅ Login successful!")
    print(f"   Role: {data.get('role')}")
    print(f"   MFA Verified: {data.get('mfa_verified')}")
else:
    print(f"   ❌ Login failed: {data.get('error')}")

# ── Test 3: MFA Setup (Super Admin Only) ──
print("\n📋 Test 3: MFA Setup")
response = test_mfa_setup("Analyst")
print(f"   Status: {response.status_code}")
data = response.json()
if response.status_code == 200:
    print(f"   ✅ MFA setup successful!")
    print(f"   Secret: {data.get('secret', 'N/A')}")
    print(f"   Backup Codes: {len(data.get('backup_codes', []))} codes generated")
    print(f"   QR Code: {'Generated' if data.get('qr_code') else 'Not generated'}")
else:
    print(f"   ❌ MFA setup failed: {data.get('error')}")

# ── Test 4: Lockout Trigger (3 failed attempts) ──
print("\n📋 Test 4: Lockout Trigger (3 failed attempts)")
for i in range(1, 4):
    response = test_login("admin", f"wrongpassword_{i}")
    print(f"   Attempt {i}: Status {response.status_code}")
    if response.status_code == 429:
        data = response.json()
        print(f"   🔒 LOCKOUT TRIGGERED: {data.get('error')}")
        break

# ── Test 5: Break Glass (if configured) ──
print("\n📋 Test 5: Break Glass Recovery")
# Note: This requires a break-glass code to be pre-configured in the DB
# Uncomment and set a valid code to test
# response = test_break_glass("admin", "test-break-code-123")
# print(f"   Status: {response.status_code}")
# print(f"   Response: {response.json()}")

print("\n" + "="*60)
print("✅ MFA Tests Complete!")
print("="*60)