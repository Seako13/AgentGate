import requests
import time

url = "https://agentgate-ma1m.onrender.com/api/process_log"
# Or use your Render URL: https://agentgate-ma1m.onrender.com/api/process_log

logs = [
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

for i, log in enumerate(logs):
    print(f"Sending log {i+1}/{len(logs)}...")
    response = requests.post(url, json={"log_line": log})
    print(response.json())
    time.sleep(0.5)  # Wait half a second between logs