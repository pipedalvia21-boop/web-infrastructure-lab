import sqlite3
import bcrypt
import time
import re
from collections import defaultdict
from functools import wraps
from flask import Flask, request, jsonify, make_response, g
from flask_cors import CORS

app = Flask(__name__)
CORS(app, supports_credentials=True, origins=["http://localhost:8080", "null"])

# Rate limiter
rate_limit_store = defaultdict(list)
RATE_LIMIT = 30
RATE_WINDOW = 60

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.remote_addr
        now = time.time()
        rate_limit_store[ip] = [t for t in rate_limit_store[ip] if now - t < RATE_WINDOW]
        if len(rate_limit_store[ip]) >= RATE_LIMIT:
            return jsonify({"error": "Rate limit exceeded"}), 429
        rate_limit_store[ip].append(now)
        return f(*args, **kwargs)
    return decorated

# WAF
XSS_PATTERNS = [r"<script", r"javascript:", r"on\w+\s*=", r"<iframe"]
SQL_PATTERNS = [r"UNION.*SELECT", r"DROP.*TABLE", r"--\s", r"\/\*.*\*\/"]

@app.before_request
def waf():
    data = str(request.data) + str(request.args)
    for p in XSS_PATTERNS + SQL_PATTERNS:
        if re.search(p, data, re.IGNORECASE):
            return jsonify({"error": "Blocked by WAF", "reason": p}), 403

@app.before_request
def log_request():
    g.start = time.time()
    print(f"[REQ] {request.method} {request.path} from {request.remote_addr}")

@app.after_request
def log_response(response):
    ms = round((time.time() - g.start) * 1000, 2)
    print(f"[RES] {response.status_code} | {ms}ms | instance: backend-python-1")
    response.headers["X-Served-By"] = "backend-python-1"
    return response

def get_db():
    conn = sqlite3.connect("database/db.sqlite3")
    conn.row_factory = sqlite3.Row
    return conn

def sanitize(text):
    return re.sub(r'<[^>]*>', '', str(text)).strip()[:2000]

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = request.cookies.get("session")
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE username=?", (user,)).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Invalid session"}), 401
        return f(*args, **kwargs)
    return decorated

@app.route("/")
def health():
    return jsonify({"status": "online", "instance": "backend-python-1"})

@app.route("/api/register", methods=["POST"])
@rate_limit
def register():
    data = request.get_json()
    username = sanitize(data.get("username", ""))
    password = data.get("password", "")
    if len(username) < 3 or len(password) < 6:
        return jsonify({"error": "Username min 3 chars, password min 6"}), 400
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    try:
        conn = get_db()
        conn.execute("INSERT INTO users (username, password) VALUES (?,?)", (username, hashed))
        conn.commit()
        conn.close()
        return jsonify({"message": "Account created"}), 201
    except:
        return jsonify({"error": "Username already taken"}), 409

@app.route("/api/login", methods=["POST"])
@rate_limit
def login():
    data = request.get_json()
    username = sanitize(data.get("username", ""))
    password = data.get("password", "")
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if user and bcrypt.checkpw(password.encode(), user["password"].encode()):
        res = make_response(jsonify({"message": "Login successful", "user": {"username": username}}))
        res.set_cookie("session", username, httponly=True, samesite="Lax", max_age=86400)
        return res
    return jsonify({"error": "Invalid credentials"}), 401

@app.route("/api/logout", methods=["POST"])
def logout():
    res = make_response(jsonify({"message": "Logged out"}))
    res.delete_cookie("session")
    return res

@app.route("/api/me")
@require_auth
def me():
    return jsonify({"user": {"username": request.cookies.get("session")}})

@app.route("/api/posts")
@rate_limit
def get_posts():
    conn = get_db()
    posts = [dict(r) for r in conn.execute("SELECT * FROM posts ORDER BY created_at DESC").fetchall()]
    conn.close()
    return jsonify({"posts": posts})

@app.route("/api/posts", methods=["POST"])
@require_auth
@rate_limit
def create_post():
    data = request.get_json()
    title = sanitize(data.get("title", ""))
    content = sanitize(data.get("content", ""))
    author = request.cookies.get("session")
    if not title or not content:
        return jsonify({"error": "Title and content required"}), 400
    conn = get_db()
    conn.execute("INSERT INTO posts (title, content, author) VALUES (?,?,?)", (title, content, author))
    conn.commit()
    conn.close()
    return jsonify({"message": "Post created"}), 201

@app.route("/api/stats")
def stats():
    conn = get_db()
    users = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
    posts = conn.execute("SELECT COUNT(*) as c FROM posts").fetchone()["c"]
    conn.close()
    return jsonify({"users": users, "posts": posts, "waf_status": "active", "rate_limit": "30 req/60s"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)
