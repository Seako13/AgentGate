import requests
import time

URL = "https://agentgate-ma1m.onrender.com/api/process_log"

logs = [
    # SSH Brute Force from 10.10.10.200
    "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
    "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.200 port 22 ssh2",
    "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.200 port 22 ssh2",
    # Port Scan from same IP (Nginx 404 logs)
    "10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    "10.10.10.200 - - [15/Jun/2026:14:32:21 +0000] \"GET /wp-admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    "10.10.10.200 - - [15/Jun/2026:14:32:26 +0000] \"GET /config HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    # SQL Injection from same IP
    "10.10.10.200 - - [15/Jun/2026:14:32:31 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
]

for log in logs:
    response = requests.post(URL, json={"log_line": log})
    print(response.json())
    time.sleep(0.5)