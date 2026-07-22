import requests
import time

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

logs = [
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 185.130.5.253 port 22 ssh2",
]

print("🧪 Test 5: Known Malicious IP (Threat Intelligence)")
print("Expected: Known Malicious flag, Band: CONTAIN (floor 50)")
print("-" * 50)

for log in logs:
    response = requests.post(URL, json={"log_line": log})
    data = response.json()
    print(f"IP: {data.get('event', {}).get('source_ip')}")
    print(f"Risk Score: {data.get('correlation_score')}")
    print(f"Band: {data.get('band')}")
    print(f"Action: {data.get('action')}")
    print(f"Known Malicious: {data.get('known_malicious')}")
    print(f"LLM Reasoning: {data.get('llm_reasoning', 'N/A')[:80]}...")