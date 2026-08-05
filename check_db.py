import pymysql
import os

conn = pymysql.connect(
    host='mysql-183c5adc-seakomothowakgosi35-b4cb.h.aivencloud.com',
    user='avnadmin',
    password='YOUR_AIVEN_PASSWORD',
    database='defaultdb',
    port=23546,
    ssl={'ca': 'ca.pem'}
)

cursor = conn.cursor()
cursor.execute("SELECT COUNT(*) FROM login_attempts")
count = cursor.fetchone()[0]
print(f"login_attempts count: {count}")

cursor.execute("SELECT * FROM login_attempts ORDER BY created_at DESC LIMIT 5")
for row in cursor.fetchall():
    print(row)

conn.close()