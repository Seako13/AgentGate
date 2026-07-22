import requests
import time

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

logs = [
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.50 port 22 ssh2",
    "10.10.10.60 - - [15/Jun/2026:14:32:06 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    "10.10.10.70 - - [15/Jun/2026:14:32:11 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
]

print("🧪 Test 6: Multiple IPs (No Correlation)")
print("Expected: Individual scores, no correlation multiplier")
print("-" * 50)

for log in logs:
    response = requests.post(URL, json={"log_line": log})
    data = response.json()
    print(f"IP: {data.get('event', {}).get('source_ip')} | Risk: {data.get('correlation_score')} | Band: {data.get('band')} | Action: {data.get('action')}")
    time.sleep(0.3)