import mysql.connector

conn = mysql.connector.connect(
    host='localhost',      # or your MySQL server IP
    user='root',           # your MySQL username
    password='your_password',
    database='agentgate'
)

cursor = conn.cursor()
cursor.execute("SELECT 1")
print("✅ MySQL connection successful!")
conn.close()