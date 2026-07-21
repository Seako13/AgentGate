import requests
import time

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

logs = [
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.50 port 22 ssh2",
    "10.10.10.60 - - [15/Jun/2026:14:32:06 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    "10.10.10.70 - - [15/Jun/2026:14:32:11 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
]

for log in logs:
    response = requests.post(URL, json={"log_line": log})
    print(response.json())
    time.sleep(0.5)