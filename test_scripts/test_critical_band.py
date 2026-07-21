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

for log in logs:
    response = requests.post(URL, json={"log_line": log})
    print(response.json())
    time.sleep(0.5)