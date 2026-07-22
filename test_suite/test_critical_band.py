import requests
import time

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

logs = [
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
]

print("🧪 Test 7: Critical Band (15 Failed Logins)")
print("Expected: Risk score 80+, Band: CRITICAL, Action: ISOLATE_OR_HONEYPOT")
print("-" * 50)

for i, log in enumerate(logs):
    response = requests.post(URL, json={"log_line": log})
    data = response.json()
    print(f"Log {i+1}: Risk: {data.get('correlation_score')} | Band: {data.get('band')} | Action: {data.get('action')}")
    time.sleep(0.2)