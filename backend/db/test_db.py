import psycopg
from dotenv import load_dotenv
import os

load_dotenv()

try:
    conn = psycopg.connect(
        host="localhost",
        port=os.getenv("POSTGRES_PORT"),
        dbname=os.getenv("POSTGRES_DB"),
        user=os.getenv("POSTGRES_USER"),
        password=os.getenv("POSTGRES_PASSWORD")
    )

    print("PostgreSQL connected successfully!")

    with conn.cursor() as cur:
        cur.execute("""
            SELECT current_database(), current_user, NOW();
        """)

        result = cur.fetchone()
        print(result)

    conn.close()

except Exception as e:
    print("Connection failed:", e)