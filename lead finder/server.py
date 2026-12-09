import hashlib
import json
import os
import secrets
import smtplib
import sqlite3
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import bcrypt
import jwt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request, send_from_directory, session, url_for

try:
    from authlib.integrations.flask_client import OAuth
except ImportError:
    OAuth = None


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

JWT_SECRET = os.getenv("JWT_SECRET")
if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET is required in .env before starting the server")

DATABASE_PATH = os.getenv("DATABASE_PATH", str(BASE_DIR / "leadfinder.sqlite3"))
COOKIE_NAME = "leadfinder_token"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
JWT_DAYS = int(os.getenv("JWT_DAYS", "7"))

app = Flask(__name__, static_folder=str(BASE_DIR))
app.secret_key = JWT_SECRET
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
google = None
if OAuth and GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    oauth = OAuth(app)
    google = oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


@app.after_request
def local_frontend_access(response):
    # Allows the standalone HTML file or an IDE preview on localhost to call this local API.
    origin = request.headers.get("Origin")
    if origin == "null" or origin and origin.startswith(("http://127.0.0.1:", "http://localhost:")):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    if request.path == "/":
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_verified INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS saved_leads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            list_name TEXT NOT NULL,
            lead_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, list_name, lead_json),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS user_leads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            lead_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, lead_json),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS saved_filters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            values_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, name),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS search_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            query_json TEXT NOT NULL,
            result_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS lead_overrides (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            lead_key TEXT NOT NULL,
            override_json TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, lead_key),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS workflow_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL,
            details_json TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """
    )
    connection.commit()
    connection.close()


def json_error(message, status=400):
    return jsonify({"error": message}), status


def lead_department(title):
    value = str(title or "").lower()
    if any(word in value for word in ("sales", "business development", "account")):
        return "sales"
    if any(word in value for word in ("marketing", "growth", "brand")):
        return "marketing"
    if any(word in value for word in ("operation", "admin", "logistics")):
        return "operations"
    if any(word in value for word in ("it", "technical", "software", "engineer")):
        return "it"
    if any(word in value for word in ("support", "success", "customer")):
        return "customer success"
    return "executive"


def lead_seniority(title):
    value = str(title or "").lower()
    if any(word in value for word in ("ceo", "founder", "chief", "owner")):
        return "c-level"
    if any(word in value for word in ("vp", "vice president", "director", "head")):
        return "vp / director"
    if any(word in value for word in ("manager", "lead")):
        return "manager"
    return "individual contributor"


def issue_token(user):
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": str(user["id"]), "email": user["email"], "iat": now, "exp": now + timedelta(days=JWT_DAYS)},
        JWT_SECRET,
        algorithm="HS256",
    )


def set_auth_cookie(response, token):
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=JWT_DAYS * 86400,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="Lax",
        path="/",
    )
    return response


def current_user():
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return db().execute("SELECT id, name, email, is_verified FROM users WHERE id = ?", (payload["sub"],)).fetchone()
    except (jwt.InvalidTokenError, KeyError, ValueError):
        return None


def auth_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return json_error("Unauthorized", 401)
        g.user = user
        return view(*args, **kwargs)

    return wrapped


def user_json(user):
    return {"id": user["id"], "name": user["name"], "email": user["email"]}


def valid_email(email):
    return bool(email) and len(email) <= 254 and "@" in email and "." in email.rsplit("@", 1)[-1]


def lead_key(lead):
    identity = "|".join(str(lead.get(key, "")).strip().lower() for key in ("n", "co", "em"))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]


def record_workflow_event(connection, user_id, event_type, status="success", details=None):
    connection.execute(
        "INSERT INTO workflow_events (user_id, event_type, status, details_json) VALUES (?, ?, ?, ?)",
        (user_id, event_type, status, json.dumps(details or {})),
    )


def email_quality(email):
    if not email:
        return "missing"
    return "format_checked" if valid_email(email) else "invalid_format"


def normalize_lead(lead, source="Demo sample"):
    item = dict(lead)
    item.setdefault("source", source)
    item.setdefault("source_url", "")
    item.setdefault("last_updated", datetime.now(timezone.utc).date().isoformat())
    item.setdefault("email_status", email_quality(item.get("em")))
    item.setdefault("verification_status", "Format checked" if item.get("email_status") == "format_checked" else ("No email" if item.get("email_status") == "missing" else "Invalid format"))
    item.setdefault("confidence", "Low" if source == "Demo sample" else "Medium")
    item.setdefault("permission_status", "Demo only" if source == "Demo sample" else "Customer-provided")
    item.setdefault("limitations", "Demo record; do not use for outreach" if source == "Demo sample" else "Confirm consent and current role before outreach")
    item.setdefault("qualification_status", "Needs review")
    item.setdefault("enrichment_status", "Basic")
    item.setdefault("outreach_status", "Not contacted")
    item.setdefault("pipeline_stage", "New")
    item.setdefault("notes", "")
    return item


def send_reset_email(email, reset_url):
    host = os.getenv("SMTP_HOST")
    if not host:
        app.logger.warning("SMTP is not configured. Password reset URL for %s: %s", email, reset_url)
        return False
    message = EmailMessage()
    message["Subject"] = "Reset your ProspectNexa password"
    message["From"] = os.getenv("SMTP_FROM", os.getenv("SMTP_USER", "no-reply@example.com"))
    message["To"] = email
    message.set_content("Use this link to reset your ProspectNexa password:\n\n" + reset_url + "\n\nThis link expires in 30 minutes.")
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=15) as smtp:
        smtp.starttls()
        smtp.login(os.getenv("SMTP_USER", ""), os.getenv("SMTP_PASSWORD", ""))
        smtp.send_message(message)
    return True


@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "Lead finder.html")


@app.get("/api/auth/me")
def me():
    user = current_user()
    return jsonify({"authenticated": bool(user), "user": user_json(user) if user else None})


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    confirm = str(data.get("confirm_password", ""))
    if not name or len(name) > 120:
        return json_error("Please enter a valid name")
    if not valid_email(email):
        return json_error("Please enter a valid email address")
    if len(password) < 8:
        return json_error("Password must be at least 8 characters")
    if password != confirm:
        return json_error("Passwords do not match")
    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    try:
        connection = db()
        cursor = connection.execute("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)", (name, email, password_hash))
        connection.commit()
        user = connection.execute("SELECT id, name, email FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
    except sqlite3.IntegrityError:
        return json_error("An account with this email already exists. Please log in.", 409)
    response = jsonify({"user": user_json(user)})
    return set_auth_cookie(response, issue_token(user)), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    user = db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None:
        return json_error("Account not found, please sign up first", 404)
    if not bcrypt.checkpw(password.encode("utf-8"), user["password_hash"].encode("utf-8")):
        return json_error("Invalid email or password", 401)
    response = jsonify({"user": user_json(user)})
    return set_auth_cookie(response, issue_token(user))


@app.post("/api/auth/logout")
def logout():
    response = jsonify({"ok": True})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@app.get("/api/auth/google/config")
def google_config():
    return jsonify({"enabled": google is not None})


@app.get("/api/auth/google/start")
def google_start():
    if google is None:
        return json_error("Google login is not configured", 503)
    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI") or url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)


@app.get("/api/auth/google/callback")
def google_callback():
    if google is None:
        return json_error("Google login is not configured", 503)
    try:
        token = google.authorize_access_token()
        profile = token.get("userinfo") or {}
        email = str(profile.get("email", "")).strip().lower()
        name = str(profile.get("name") or profile.get("given_name") or "Google user").strip()
        if not email or not profile.get("email_verified", True):
            return json_error("Google account email could not be verified", 400)
        connection = db()
        user = connection.execute("SELECT id, name, email FROM users WHERE email = ?", (email,)).fetchone()
        if user is None:
            random_hash = bcrypt.hashpw(secrets.token_urlsafe(32).encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
            cursor = connection.execute("INSERT INTO users (name, email, password_hash, is_verified) VALUES (?, ?, ?, 1)", (name, email, random_hash))
            connection.commit()
            user = connection.execute("SELECT id, name, email FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
        response = send_from_directory(BASE_DIR, "Lead finder.html")
        return set_auth_cookie(response, issue_token(user))
    except Exception as error:
        app.logger.error("Google OAuth failed: %s", error)
        return json_error("Google sign-in could not be completed", 400)


@app.post("/api/auth/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    generic = {"message": "If an account exists, a password reset link has been sent."}
    user = db().execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()
    if not user or not valid_email(email):
        return jsonify(generic)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires = datetime.now(timezone.utc) + timedelta(minutes=30)
    connection = db()
    connection.execute("DELETE FROM password_resets WHERE user_id = ? OR expires_at < ?", (user["id"], datetime.now(timezone.utc).isoformat()))
    connection.execute("INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)", (user["id"], token_hash, expires.isoformat()))
    connection.commit()
    reset_url = request.host_url.rstrip("/") + "/?reset=" + raw_token
    try:
        send_reset_email(email, reset_url)
    except (OSError, smtplib.SMTPException) as error:
        app.logger.error("Could not send password reset email: %s", error)
    return jsonify(generic)


@app.post("/api/auth/reset-password")
def reset_password():
    data = request.get_json(silent=True) or {}
    raw_token = str(data.get("token", ""))
    password = str(data.get("password", ""))
    if len(password) < 8:
        return json_error("Password must be at least 8 characters")
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    reset = db().execute("SELECT * FROM password_resets WHERE token_hash = ? AND used_at IS NULL", (token_hash,)).fetchone()
    if not reset or datetime.fromisoformat(reset["expires_at"]) < datetime.now(timezone.utc):
        return json_error("This reset link is invalid or expired", 400)
    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    connection = db()
    connection.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, reset["user_id"]))
    connection.execute("UPDATE password_resets SET used_at = ? WHERE id = ?", (datetime.now(timezone.utc).isoformat(), reset["id"]))
    connection.commit()
    return jsonify({"message": "Password reset successful. You can now log in."})


SAMPLE_LEADS = [
    {"n": "Olivia Clarke", "t": "CEO", "co": "Brightline Telecom", "ind": "Telecom", "sz": "51-200", "ctry": "United Kingdom", "loc": "London", "em": "olivia.clarke@brightlinetelecom.example"},
    {"n": "Harry Patel", "t": "Head of Sales", "co": "Northway Logistics", "ind": "Logistics", "sz": "201-500", "ctry": "United Kingdom", "loc": "Manchester", "em": "harry.patel@northwaylogistics.example"},
    {"n": "Amelia Evans", "t": "Marketing Manager", "co": "Greenfield Dental Group", "ind": "Healthcare", "sz": "11-50", "ctry": "United Kingdom", "loc": "Leeds", "em": "amelia.evans@greenfielddentalgroup.example"},
    {"n": "Jack Hughes", "t": "Operations Director", "co": "Harbor Cloud Voice", "ind": "Telecom", "sz": "11-50", "ctry": "United Kingdom", "loc": "Bristol", "em": ""},
    {"n": "Priya Khan", "t": "IT Manager", "co": "Kestrel Software", "ind": "Software", "sz": "51-200", "ctry": "United States", "loc": "Austin", "em": "priya.khan@kestrelsoftware.example"},
    {"n": "Tom Walker", "t": "Founder", "co": "Sunrise Travel", "ind": "Travel", "sz": "11-50", "ctry": "Nepal", "loc": "Kathmandu", "em": "tom.walker@sunrisetravel.example"},
]


@app.get("/api/leads/search")
@auth_required
def search_leads():
    query = {key: request.args.get(key, "").strip().lower() for key in ("q", "company", "title", "department", "seniority", "industry", "size", "country", "location", "email_status", "qualification", "source")}
    rows = [normalize_lead(lead, "Demo sample") for lead in SAMPLE_LEADS]
    imported_rows = db().execute("SELECT lead_json FROM user_leads WHERE user_id = ? ORDER BY id", (g.user["id"],)).fetchall()
    rows.extend(normalize_lead(json.loads(row["lead_json"]), "Customer import") for row in imported_rows)
    override_rows = db().execute("SELECT lead_key, override_json FROM lead_overrides WHERE user_id = ?", (g.user["id"],)).fetchall()
    overrides = {row["lead_key"]: json.loads(row["override_json"]) for row in override_rows}
    rows = [{**lead, **overrides.get(lead_key(lead), {})} for lead in rows]
    unique_rows = []
    seen = set()
    for lead in rows:
        identity = (lead.get("n", ""), lead.get("co", ""), lead.get("em", ""))
        if identity not in seen:
            seen.add(identity)
            unique_rows.append(lead)
    rows = unique_rows
    filtered_rows = []
    for lead in rows:
        haystack = " ".join(str(lead.get(key, "")) for key in ("n", "t", "co", "ind", "ctry", "loc")).lower()
        if query["q"] and query["q"] not in haystack:
            continue
        if query["company"] and query["company"] not in lead["co"].lower():
            continue
        if query["title"] and query["title"] != lead["t"].lower():
            continue
        if query["department"] and query["department"] != lead_department(lead.get("t")):
            continue
        if query["seniority"] and query["seniority"] != lead_seniority(lead.get("t")):
            continue
        if query["industry"] and query["industry"] != lead["ind"].lower():
            continue
        if query["size"] and query["size"] != lead["sz"].lower():
            continue
        if query["country"] and query["country"] != lead["ctry"].lower():
            continue
        if query["location"] and query["location"] not in (lead["loc"] + " " + lead["ctry"]).lower():
            continue
        if query["email_status"]:
            email_filter = {"verified": "format_checked", "risky": "unknown", "invalid": "invalid_format", "missing": "missing"}.get(query["email_status"], query["email_status"])
            if email_filter not in (lead.get("email_status", ""), lead.get("verification_status", "").lower()):
                continue
        if query["qualification"] and query["qualification"] != lead.get("qualification_status", "").lower():
            continue
        if query["source"] and query["source"] != lead.get("source", "").lower():
            continue
        filtered_rows.append(lead)
    connection = db()
    connection.execute("INSERT INTO search_history (user_id, query_json, result_count) VALUES (?, ?, ?)", (g.user["id"], json.dumps(query), len(filtered_rows)))
    record_workflow_event(connection, g.user["id"], "search", "success", {"count": len(filtered_rows), "query": query})
    connection.commit()
    return jsonify({"leads": filtered_rows})


@app.post("/api/leads/import")
@auth_required
def import_leads():
    data = request.get_json(silent=True) or {}
    leads = data.get("leads", [])
    if not isinstance(leads, list):
        return json_error("Invalid leads payload")
    connection = db()
    existing_rows = connection.execute("SELECT lead_json FROM user_leads WHERE user_id = ?", (g.user["id"],)).fetchall()
    existing_keys = {lead_key(json.loads(row["lead_json"])) for row in existing_rows}
    seen_keys = set()
    added = 0
    duplicates = 0
    for lead in leads:
        if isinstance(lead, dict) and lead.get("n") and lead.get("co"):
            normalized = normalize_lead(lead, "Customer import")
            key = lead_key(normalized)
            if key in existing_keys or key in seen_keys:
                duplicates += 1
                continue
            cursor = connection.execute("INSERT OR IGNORE INTO user_leads (user_id, lead_json) VALUES (?, ?)", (g.user["id"], json.dumps(normalized, sort_keys=True)))
            if cursor.rowcount:
                added += cursor.rowcount
                seen_keys.add(key)
            else:
                duplicates += 1
    record_workflow_event(connection, g.user["id"], "import", "success", {"added": added, "duplicates": duplicates})
    connection.commit()
    return jsonify({"added": added, "duplicates": duplicates})


@app.delete("/api/leads/import")
@auth_required
def clear_imported_leads():
    db().execute("DELETE FROM user_leads WHERE user_id = ?", (g.user["id"],))
    db().commit()
    return jsonify({"ok": True})


@app.post("/api/leads/action")
@auth_required
def lead_action():
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", "")).strip().lower()
    leads = data.get("leads", [])
    if action not in ("qualify", "review", "disqualify", "enrich", "verify", "outreach", "pipeline") or not isinstance(leads, list):
        return json_error("Invalid workflow action")
    pipeline_stage = str(data.get("stage", "New")).strip()
    if action == "pipeline" and pipeline_stage not in ("New", "Contacted", "Interested", "Won", "Lost"):
        return json_error("Invalid pipeline stage")
    now = datetime.now(timezone.utc).isoformat()
    connection = db()
    for lead in leads:
        if not isinstance(lead, dict) or not lead.get("n"):
            continue
        override = {}
        if action == "qualify":
            override = {"qualification_status": "Qualified", "qualified_at": now}
        elif action == "review":
            override = {"qualification_status": "Needs review"}
        elif action == "disqualify":
            override = {"qualification_status": "Disqualified"}
        elif action == "enrich":
            override = {"enrichment_status": "Enriched", "enriched_at": now, "confidence": "Medium"}
        elif action == "verify":
            quality = email_quality(lead.get("em"))
            override = {"email_status": quality, "verification_status": "Format checked" if quality == "format_checked" else ("No email" if quality == "missing" else "Invalid format"), "verified_at": now, "limitations": "Format check only; mailbox deliverability is not connected"}
        elif action == "outreach":
            outreach_status = str(data.get("status", "Contacted")).strip() or "Contacted"
            override = {"outreach_status": outreach_status, "last_contacted_at": now}
        elif action == "pipeline":
            override = {
                "pipeline_stage": pipeline_stage,
                "notes": str(data.get("notes", "")).strip(),
                "pipeline_updated_at": now,
            }
        key = lead_key(lead)
        existing_override = connection.execute("SELECT override_json FROM lead_overrides WHERE user_id = ? AND lead_key = ?", (g.user["id"], key)).fetchone()
        merged_override = json.loads(existing_override["override_json"]) if existing_override else {}
        merged_override.update(override)
        connection.execute("INSERT INTO lead_overrides (user_id, lead_key, override_json, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, lead_key) DO UPDATE SET override_json=excluded.override_json, updated_at=excluded.updated_at", (g.user["id"], key, json.dumps(merged_override), now))
        saved_rows = connection.execute("SELECT id, lead_json FROM saved_leads WHERE user_id = ?", (g.user["id"],)).fetchall()
        for saved in saved_rows:
            saved_lead = json.loads(saved["lead_json"])
            if lead_key(saved_lead) == key:
                saved_lead.update(override)
                connection.execute("UPDATE saved_leads SET lead_json = ? WHERE id = ?", (json.dumps(saved_lead, sort_keys=True), saved["id"]))
    record_workflow_event(connection, g.user["id"], action, "success", {"count": len(leads), "stage": pipeline_stage if action == "pipeline" else ""})
    connection.commit()
    return jsonify({"ok": True, "action": action})


@app.post("/api/workflow-events")
@auth_required
def workflow_event():
    data = request.get_json(silent=True) or {}
    event_type = str(data.get("event_type", "")).strip()
    status = str(data.get("status", "success")).strip()
    if not event_type:
        return json_error("event_type is required")
    connection = db()
    record_workflow_event(connection, g.user["id"], event_type, status, data.get("details", {}))
    connection.commit()
    return jsonify({"ok": True})


@app.get("/api/metrics")
@auth_required
def metrics():
    saved = db().execute("SELECT lead_json FROM saved_leads WHERE user_id = ?", (g.user["id"],)).fetchall()
    leads = [json.loads(row["lead_json"]) for row in saved]
    qualified = sum(1 for lead in leads if lead.get("qualification_status") == "Qualified")
    format_checked = sum(1 for lead in leads if lead.get("email_status") == "format_checked")
    verified = sum(1 for lead in leads if lead.get("email_status") == "verified")
    events = db().execute("SELECT event_type, status, COUNT(*) AS count FROM workflow_events WHERE user_id = ? GROUP BY event_type, status", (g.user["id"],)).fetchall()
    event_counts = {row["event_type"] + "_" + row["status"]: row["count"] for row in events}
    sourced = sum(1 for lead in leads if str(lead.get("source", "")).strip())
    coverage = round((sourced / len(leads)) * 100) if leads else 0
    return jsonify({
        "saved": len(leads),
        "qualified": qualified,
        "format_checked": format_checked,
        "verified": verified,
        "source_coverage": coverage,
        "searches": event_counts.get("search_success", 0),
        "imports": event_counts.get("import_success", 0),
        "saves": event_counts.get("save_success", 0),
        "pipeline_updates": event_counts.get("pipeline_success", 0),
        "exports": event_counts.get("export_success", 0),
        "sync_success": event_counts.get("crm_sync_success", 0),
    })


@app.get("/api/leads/saved")
@auth_required
def get_saved_leads():
    import json
    rows = db().execute("SELECT id, list_name, lead_json, created_at FROM saved_leads WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return jsonify({"leads": [{"id": row["id"], "list": row["list_name"], **json.loads(row["lead_json"]), "created_at": row["created_at"]} for row in rows]})


@app.post("/api/leads/saved")
@auth_required
def save_leads():
    data = request.get_json(silent=True) or {}
    list_name = str(data.get("list", "My list")).strip() or "My list"
    leads = data.get("leads", [])
    if not isinstance(leads, list):
        return json_error("Invalid leads payload")
    connection = db()
    added = 0
    for lead in leads:
        if isinstance(lead, dict) and lead.get("n") and lead.get("co"):
            normalized = normalize_lead(lead, lead.get("source") or "Customer import")
            cursor = connection.execute("INSERT OR IGNORE INTO saved_leads (user_id, list_name, lead_json) VALUES (?, ?, ?)", (g.user["id"], list_name, json.dumps(normalized, sort_keys=True)))
            added += cursor.rowcount
    record_workflow_event(connection, g.user["id"], "save", "success", {"count": added, "list": list_name})
    connection.commit()
    return jsonify({"ok": True, "added": added})


@app.delete("/api/leads/saved")
@auth_required
def clear_saved_leads():
    db().execute("DELETE FROM saved_leads WHERE user_id = ?", (g.user["id"],))
    db().commit()
    return jsonify({"ok": True})


@app.get("/api/filters")
@auth_required
def get_filters():
    import json
    rows = db().execute("SELECT id, name, values_json FROM saved_filters WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return jsonify({"filters": [{"id": row["id"], "name": row["name"], "values": json.loads(row["values_json"])} for row in rows]})


@app.post("/api/filters")
@auth_required
def save_filter():
    import json
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    values = data.get("values", {})
    if not name or not isinstance(values, dict):
        return json_error("Filter name and values are required")
    try:
        connection = db()
        connection.execute("INSERT INTO saved_filters (user_id, name, values_json) VALUES (?, ?, ?)", (g.user["id"], name, json.dumps(values)))
        connection.commit()
    except sqlite3.IntegrityError:
        return json_error("A filter with this name already exists", 409)
    return jsonify({"ok": True}), 201


@app.delete("/api/filters/<int:filter_id>")
@auth_required
def delete_filter(filter_id):
    db().execute("DELETE FROM saved_filters WHERE id = ? AND user_id = ?", (filter_id, g.user["id"]))
    db().commit()
    return jsonify({"ok": True})


@app.get("/api/history")
@auth_required
def history():
    import json
    rows = db().execute("SELECT id, query_json, result_count, created_at FROM search_history WHERE user_id = ? ORDER BY id DESC LIMIT 100", (g.user["id"],)).fetchall()
    return jsonify({"history": [{"id": row["id"], "query": json.loads(row["query_json"]), "result_count": row["result_count"], "created_at": row["created_at"]} for row in rows]})


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api/"):
        return json_error("Not found", 404)
    return send_from_directory(BASE_DIR, "Lead finder.html")


init_db()


if __name__ == "__main__":
    init_db()
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
