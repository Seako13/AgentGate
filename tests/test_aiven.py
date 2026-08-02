import pymysql
import os

# Your Aiven details
conn = pymysql.connect(
    host='mysql-183c5adc-seakomothowakgosi35-b4cb.h.aivencloud.com',  # Replace with your host
    port=23546,                         # Replace with your port
    user='avnadmin',                    # Replace with your user
    password='AVNS_EePWaDuJgHMHQ_1wIFW',           # Replace with your password
    database='agentgate',
    ssl={'ca': 'ca.pem'}                # ca.pem file in project folder
)

cursor = conn.cursor()
cursor.execute("SELECT username, role FROM users")
print(cursor.fetchall())

conn.close()
print("✅ Connected to Aiven successfully!")