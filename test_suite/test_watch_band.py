import requests
import time

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

logs = [
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.100 port 22 ssh2",
    "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.100 port 22 ssh2",
]

print("🧪 Test 2: 5 Failed Logins (Watch Band)")
print("Expected: Risk score 25, Band: WATCH, Action: ALERT_ONLY")
print("-" * 50)

for log in logs:
    response = requests.post(URL, json={"log_line": log})
    data = response.json()
    print(f"IP: {data.get('event', {}).get('source_ip')} | Risk: {data.get('correlation_score')} | Band: {data.get('band')} | Action: {data.get('action')}")
    time.sleep(0.3)