#!/usr/bin/env python3
"""
Automated Feedback Loop Test — AgentGate
Generates 100+ incidents, validates them as TP/FP/FN, and triggers retraining.
"""

import requests
import time
import random
import json

# ── Configuration ──────────────────────────────────────────────────────────
BASE_URL = "https://agentgate-ma1m.onrender.com"
API_PROCESS = f"{BASE_URL}/api/process_log"
API_STATS = f"{BASE_URL}/api/stats"
API_VALIDATE = f"{BASE_URL}/api/validate"
API_CLEAR = f"{BASE_URL}/api/clear"

# ── Sample Logs ──────────────────────────────────────────────────────────
SSH_LOGS = [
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
]

NGINX_LOGS = [
    '10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] "GET /admin HTTP/1.1" 404 196 "-" "nmap/7.94"',
    '10.10.10.200 - - [15/Jun/2026:14:32:21 +0000] "GET /wp-admin HTTP/1.1" 404 196 "-" "nmap/7.94"',
    '10.10.10.200 - - [15/Jun/2026:14:32:26 +0000] "GET /login.php?user=admin\' OR \'1\'=\'1 HTTP/1.1" 200 4321 "-" "Mozilla/5.0"',
]

SQLI_LOGS = [
    '10.10.10.200 - - [15/Jun/2026:14:32:31 +0000] "GET /login.php?user=admin\' OR \'1\'=\'1 HTTP/1.1" 200 4321 "-" "Mozilla/5.0"',
]

OUTCOMES = ['TRUE_POSITIVE', 'FALSE_POSITIVE', 'FALSE_NEGATIVE']


# ── Helper Functions ──────────────────────────────────────────────────────

def clear_incidents():
    """Clear all incidents before starting."""
    try:
        response = requests.post(API_CLEAR)
        print(f"🧹 Cleared incidents: {response.status_code}")
        return response.status_code == 200
    except Exception as e:
        print(f"❌ Error clearing: {e}")
        return False


def send_logs(logs, delay=0.2):
    """Send a batch of logs to AgentGate."""
    incident_ids = []
    for log in logs:
        try:
            response = requests.post(API_PROCESS, json={"log_line": log})
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'processed':
                    incident_ids.append(data.get('incident_id'))
                    print(f"✅ Sent: {data.get('incident_id')} - {data.get('event', {}).get('event_type')}")
            time.sleep(delay)
        except Exception as e:
            print(f"❌ Error sending log: {e}")
    return incident_ids


def validate_incident(incident_id, outcome):
    """Validate an incident as TP, FP, or FN."""
    try:
        response = requests.post(API_VALIDATE, json={
            "incident_id": incident_id,
            "outcome": outcome
        })
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Validated {incident_id} as {outcome}")
            return True
        else:
            print(f"❌ Failed to validate {incident_id}: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Error validating: {e}")
        return False


def get_stats():
    """Get current feedback stats."""
    try:
        response = requests.get(API_STATS)
        if response.status_code == 200:
            data = response.json()
            feedback = data.get('feedback', {})
            return {
                'total': len(data.get('incident_history', [])),
                'tp': feedback.get('true_positives', 0),
                'fp': feedback.get('false_positives', 0),
                'fn': feedback.get('false_negatives', 0),
                'validated': feedback.get('validated_incidents', 0),
                'accuracy': feedback.get('accuracy', 0),
                'retrain_count': feedback.get('retrain_count', 0),
                'retrain_triggered': feedback.get('retrain_triggered', False)
            }
    except Exception as e:
        print(f"❌ Error getting stats: {e}")
    return None


def print_stats(stats, phase=""):
    """Pretty print stats."""
    if not stats:
        return
    print(f"\n📊 Stats {phase}:")
    print(f"   Total Incidents: {stats['total']}")
    print(f"   TP (Correct Catch): {stats['tp']}")
    print(f"   FP (False Alarm): {stats['fp']}")
    print(f"   FN (Missed Attack): {stats['fn']}")
    print(f"   Validated: {stats['validated']}/100")
    print(f"   Accuracy: {stats['accuracy']:.2%}")
    print(f"   Retrain Count: {stats['retrain_count']}")
    print(f"   Retrain Triggered: {stats['retrain_triggered']}")


# ── Main Test ─────────────────────────────────────────────────────────────

def run_feedback_test():
    print("=" * 60)
    print("🧪 AgentGate — Automated Feedback Loop Test (100 Validations)")
    print("=" * 60)
    
    # ── Step 1: Clear everything ──────────────────────────────────────────
    print("\n📌 Step 1: Clearing existing incidents...")
    clear_incidents()
    time.sleep(1)
    
    # ── Step 2: Generate 100+ incidents ──────────────────────────────────
    print("\n📌 Step 2: Generating 100+ incidents...")
    
    all_incident_ids = []
    
    # Send SSH brute-force logs in batches
    print("\n   🔹 Sending SSH brute-force logs...")
    for batch in range(8):  # 8 batches of 10 = 80 incidents
        ids = send_logs(SSH_LOGS, delay=0.1)
        all_incident_ids.extend(ids)
        time.sleep(1)
    
    # Send coordinated attack logs
    print("\n   🔹 Sending coordinated attack logs...")
    for batch in range(3):  # 3 batches of 6 = 18 incidents
        ids = send_logs(SSH_LOGS[:5] + SQLI_LOGS, delay=0.1)
        all_incident_ids.extend(ids)
        time.sleep(1)
    
    # Send Nginx logs
    print("\n   🔹 Sending Nginx logs...")
    for batch in range(2):  # 2 batches of 3 = 6 incidents
        ids = send_logs(NGINX_LOGS, delay=0.1)
        all_incident_ids.extend(ids)
        time.sleep(1)
    
    print(f"\n📋 Generated {len(all_incident_ids)} incidents")
    
    # ── Step 3: Get initial stats ────────────────────────────────────────
    print("\n📌 Step 3: Checking initial stats...")
    initial_stats = get_stats()
    print_stats(initial_stats, "initial")
    
    # ── Step 4: Validate 100+ incidents ──────────────────────────────────
    print("\n📌 Step 4: Validating incidents...")
    
    # Get the latest list of incident IDs from the server
    response = requests.get(API_STATS)
    if response.status_code == 200:
        data = response.json()
        incident_ids = [inc['incident_id'] for inc in data.get('incident_history', [])]
        print(f"📋 Found {len(incident_ids)} incidents to validate")
        
        # Validate up to 100 incidents
        validated_count = 0
        total_to_validate = min(100, len(incident_ids))
        
        for i, inc_id in enumerate(incident_ids[:total_to_validate]):
            outcome = random.choice(OUTCOMES)
            if validate_incident(inc_id, outcome):
                validated_count += 1
            
            # Print stats every 10 validations
            if validated_count % 10 == 0 and validated_count > 0:
                stats = get_stats()
                print_stats(stats, f"after {validated_count} validations")
            
            # Slight delay to avoid rate limiting
            time.sleep(0.1)
        
        print(f"\n✅ Validated {validated_count} incidents")
    
    # ── Step 5: Check final stats ────────────────────────────────────────
    print("\n📌 Step 5: Checking final stats...")
    final_stats = get_stats()
    print_stats(final_stats, "final")
    
    # ── Step 6: Summary ──────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("📊 Test Summary:")
    print(f"   ✅ Total Incidents: {final_stats['total']}")
    print(f"   ✅ Validated: {final_stats['validated']}/100")
    print(f"   ✅ Model Accuracy: {final_stats['accuracy']:.2%}")
    print(f"   ✅ Retrain Triggered: {final_stats['retrain_triggered']}")
    print(f"   ✅ Retrain Count: {final_stats['retrain_count']}")
    
    if final_stats['retrain_triggered']:
        print("\n🎉 RETRAINING TRIGGERED! The model has been updated.")
        print(f"   New Accuracy: {final_stats['accuracy']:.2%}")
    elif final_stats['validated'] >= 100:
        print("\n⚠️ 100+ incidents validated but retrain not triggered.")
        print("   Check if RETRAIN_MIN_INCIDENTS = 100 in config.py")
    else:
        remaining = 100 - final_stats['validated']
        print(f"\n⏳ Need {remaining} more validations to trigger retraining.")
    
    print("=" * 60)


if __name__ == "__main__":
    run_feedback_test()