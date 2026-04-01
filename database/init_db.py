import sqlite3
import bcrypt
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "db.sqlite3")

conn = sqlite3.connect(DB_PATH)
c = conn.cursor()

c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        author TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
""")

# Demo user
hashed = bcrypt.hashpw("demo123".encode(), bcrypt.gensalt()).decode()
try:
    c.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("demo", hashed))
    print("✅ Demo user created: demo / demo123")
except:
    print("ℹ️  Demo user already exists")

# Seed posts
posts = [
    ("Welcome to Web Infra Lab", "This project demonstrates load balancing, WAF, bcrypt auth, rate limiting and microservices.", "demo"),
    ("How the WAF Works", "Every request is scanned for XSS and SQL injection patterns before reaching the server.", "demo"),
    ("Understanding Rate Limiting", "Each IP is limited to 30 requests per minute. Exceeding returns HTTP 429.", "demo"),
]
for title, content, author in posts:
    try:
        c.execute("INSERT INTO posts (title, content, author) VALUES (?, ?, ?)", (title, content, author))
    except:
        pass

conn.commit()
conn.close()
print("✅ Database ready at", DB_PATH)

