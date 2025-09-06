import os
import uuid
import json
import base64
import threading
import requests as pyrequests
from datetime import datetime
from functools import wraps

from flask import Flask, request, jsonify, send_from_directory, g
from flask_cors import CORS
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, Boolean
from sqlalchemy.orm import declarative_base, Session
from sqlalchemy.exc import IntegrityError
import requests
from cryptography.fernet import Fernet, InvalidToken

# -------------------- CONFIG --------------------
DB_PATH = os.environ.get("ROLEX_DB_PATH", "rolex.db")
MASTER_KEY = os.environ.get("ROLEX_MASTER_KEY")
OWNER_UID = os.environ.get("ROLEX_OWNER_UID")
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL")

if not MASTER_KEY or not OWNER_UID:
    raise RuntimeError("Set ROLEX_MASTER_KEY and ROLEX_OWNER_UID before running.")

fernet = Fernet(MASTER_KEY.encode())

# Serve ../public folder because app.py is in backend/
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "..", "public")

app = Flask(__name__, static_folder=PUBLIC_DIR, static_url_path="")
CORS(app)

# -------------------- DATABASE --------------------
engine = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False}, echo=False)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    uid = Column(String(36), unique=True, nullable=False)
    username = Column(String(150), unique=True, nullable=False)
    password_enc = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    signup_ip = Column(String(64), default="")
    last_login_ip = Column(String(64), default="")
    last_login_at = Column(DateTime, nullable=True)
    allowed_ips = Column(Text, default="")
    is_admin = Column(Boolean, default=False)

class RequestLog(Base):
    __tablename__ = "request_logs"
    id = Column(Integer, primary_key=True)
    user_uid = Column(String(36), nullable=True)
    client_ip = Column(String(64))
    method = Column(String(10))
    target_url = Column(Text)
    status_code = Column(Integer)
    timestamp = Column(DateTime, default=datetime.utcnow)
    meta = Column(Text, default="")

Base.metadata.create_all(engine)

# -------------------- HELPERS --------------------
def db_session():
    if "db" not in g:
        g.db = Session(engine)
    return g.db

@app.teardown_appcontext
def teardown_db(exception):
    db = g.pop("db", None)
    if db:
        db.close()

def encrypt_password(p: str) -> str:
    return fernet.encrypt(p.encode()).decode()

def decrypt_password(token: str) -> str:
    try:
        return fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        return "[decryption_failed]"

def generate_uid() -> str:
    return str(uuid.uuid4())

def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "Missing token"}), 401
        db = db_session()
        user = db.query(User).filter_by(uid=token).first()
        if not user:
            return jsonify({"error": "Invalid token"}), 401
        g.user = user
        return f(*args, **kwargs)
    return wrapper

def require_owner(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if token != OWNER_UID:
            return jsonify({"error": "Owner-only endpoint"}), 403
        return f(*args, **kwargs)
    return wrapper

# -------------------- DISCORD LOGGING --------------------
def send_discord_embed(embed):
    if not DISCORD_WEBHOOK_URL:
        return
    def _worker():
        try:
            pyrequests.post(DISCORD_WEBHOOK_URL, json={"embeds": [embed]}, timeout=5)
        except Exception as e:
            print("Discord webhook send failed:", e)
    threading.Thread(target=_worker, daemon=True).start()

def send_discord_account_event(event_type, username, uid, ip, timestamp):
    color = 0x00ff00 if event_type == "signup" else 0x2fa4ff
    embed = {
        "title": f"Rolex Account {event_type.title()}",
        "color": color,
        "fields": [
            {"name": "Username", "value": username, "inline": True},
            {"name": "UID", "value": uid, "inline": False},
            {"name": "IP", "value": ip, "inline": True},
            {"name": "Timestamp", "value": timestamp, "inline": False},
        ],
        "footer": {"text": "Rolex Account Event"}
    }
    send_discord_embed(embed)

def send_discord_proxy_log(user, client_ip, method, url, status):
    color = 0x2fa4ff if 200 <= status < 400 else 0xff0000
    embed = {
        "title": f"Rolex Proxy Request by {user.username}",
        "color": color,
        "fields": [
            {"name": "UID", "value": user.uid, "inline": False},
            {"name": "Client IP", "value": client_ip, "inline": True},
            {"name": "Method", "value": method, "inline": True},
            {"name": "URL", "value": url, "inline": False},
            {"name": "Status", "value": str(status), "inline": True}
        ],
        "footer": {"text": f"Rolex Proxy Log — {datetime.utcnow().isoformat()} UTC"}
    }
    send_discord_embed(embed)

# -------------------- ROUTES --------------------
@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

@app.route("/api/ping")
def ping():
    return jsonify({"status": "ok", "time": datetime.utcnow().isoformat()})

@app.route("/api/signup", methods=["POST"])
def signup():
    payload = request.get_json(force=True)
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""
    client_ip = request.remote_addr or request.environ.get("HTTP_X_FORWARDED_FOR", "")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400

    uid = generate_uid()
    password_enc = encrypt_password(password)

    db = db_session()
    user = User(uid=uid, username=username, password_enc=password_enc, signup_ip=client_ip)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return jsonify({"error": "username already taken"}), 400

    send_discord_account_event("signup", username, uid, client_ip, user.created_at.isoformat())
    return jsonify({"message": "ok", "uid": uid, "username": username})

@app.route("/api/login", methods=["POST"])
def login():
    payload = request.get_json(force=True)
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""
    client_ip = request.remote_addr or request.environ.get("HTTP_X_FORWARDED_FOR", "")

    db = db_session()
    user = db.query(User).filter_by(username=username).first()
    if not user:
        return jsonify({"error": "invalid credentials"}), 401

    if decrypt_password(user.password_enc) != password:
        return jsonify({"error": "invalid credentials"}), 401

    user.last_login_ip = client_ip
    user.last_login_at = datetime.utcnow()
    db.add(user)
    db.commit()

    send_discord_account_event("login", username, user.uid, client_ip, user.last_login_at.isoformat())
    return jsonify({"message": "ok", "uid": user.uid, "username": user.username})

@app.route("/api/proxy", methods=["POST"])
@require_auth
def proxy():
    payload = request.get_json(force=True)
    url = payload.get("url")
    method = (payload.get("method") or "GET").upper()
    headers = payload.get("headers") or {}
    body = payload.get("body")

    if not url:
        return jsonify({"error": "missing url"}), 400

    client_ip = request.remote_addr or request.environ.get("HTTP_X_FORWARDED_FOR", "")
    if g.user.allowed_ips and client_ip not in g.user.allowed_ips.split(","):
        return jsonify({"error": "client IP not allowed"}), 403

    db = db_session()
    log = RequestLog(user_uid=g.user.uid, client_ip=client_ip, method=method, target_url=url, status_code=0)
    db.add(log)
    db.commit()

    try:
        resp = requests.request(method, url, headers=headers, data=body, timeout=15)
        log.status_code = resp.status_code
        db.add(log)
        db.commit()

        send_discord_proxy_log(g.user, client_ip, method, url, resp.status_code)

        ctype = resp.headers.get("content-type", "application/octet-stream")
        text_like = any(t in ctype for t in ["text", "json", "xml", "javascript"])
        body_out = resp.text if text_like else base64.b64encode(resp.content).decode()

        return jsonify({
            "status": resp.status_code,
            "statusText": resp.reason,
            "headers": dict(resp.headers),
            "contentType": ctype,
            "isBinary": not text_like,
            "body": body_out
        })
    except Exception as e:
        log.status_code = -1
        db.add(log)
        db.commit()
        send_discord_proxy_log(g.user, client_ip, method, url, -1)
        return jsonify({"error": "upstream request failed", "details": str(e)}), 500

@app.route("/api/admin/decrypted_passwords", methods=["GET"])
@require_owner
def admin_decrypted():
    db = db_session()
    users = db.query(User).all()
    return jsonify({"users": [
        {
            "uid": u.uid,
            "username": u.username,
            "password": decrypt_password(u.password_enc),
            "signup_ip": u.signup_ip,
            "last_login_ip": u.last_login_ip,
            "created_at": u.created_at.isoformat(),
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None
        } for u in users
    ]})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"Rolex running on http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=True)
