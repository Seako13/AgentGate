import mysql.connector

conn = mysql.connector.connect(
    host='127.0.0.1',      # or your MySQL server IP
    user='root',           # your MySQL username
    password='your_password',
    database='agentgate'
)

cursor = conn.cursor()
cursor.execute("SELECT 1")
print("✅ MySQL connection successful!")
conn.close()