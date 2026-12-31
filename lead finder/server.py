import hashlib
import json
import os
import secrets
import smtplib
import sqlite3
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import bcrypt
import jwt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, redirect, request, send_from_directory, session, url_for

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
JWT_DAYS = int(os.getenv("JWT_DAYS", "30"))
AI_API_KEY = os.getenv("AI_API_KEY", "").strip()
AI_BASE_URL = os.getenv("AI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
AI_MODEL = os.getenv("AI_MODEL", "gpt-4o-mini").strip()
AI_TIMEOUT = int(os.getenv("AI_TIMEOUT", "25"))

PROJECT_ASSISTANT_KNOWLEDGE = """
Product: Best Leads Finder, a B2B prospecting workspace.
Positioning: Find companies and decision-makers, review business contact data,
and organize prospects into a practical sales workflow in one workspace.
Brand: The product name is Best Leads Finder. Use Best Leads Finder in customer-facing answers.

Current working features:
- Account signup/login/logout with bcrypt password hashes and secure auth cookies.
- Lead search with keyword, company, job title, department, seniority, industry,
  company size, country, city/location, email status, qualification, and source filters.
- Job-title and industry suggestions, saved filters, imported leads, duplicate detection,
  automatic column mapping, saved lead lists, notes, pipeline stages, CSV export,
  outreach status tracking, search history, and a Companies view.
- Admin workspace is available to authorized admin roles at /admin. It includes users,
  leads, companies, reports, notifications, activity logs, and settings.
- The dashboard supports dark and light themes.
- The dashboard has People search, Companies, Saved lists, Import center, Search history,
  Data quality, Follow-up plans, Email drafts, Notes & tasks, Meetings, Connections,
  Automations, Visitor leads, and Form leads navigation. Some navigation modules are
  placeholders or require a configured provider; do not describe them as live integrations.
- The public landing page explains Features, How it works, Pricing, FAQ, trust rules,
  demo search, and the self-guided workflow. Landing-page prices are examples only.

Data and trust rules:
- Demo/sample records are fictional and must be called demo data.
- An email format check is not mailbox deliverability verification.
- Each contact can show source, freshness/last-updated information, status,
  confidence, permission status, and limitations.
- Real enrichment, mailbox verification, CRM sync, email sending, calling,
  calendar scheduling, and licensed provider search are unavailable until configured.
- Never claim a contact is verified unless a real verification provider completed the check.

Common user guidance:
- To find leads: open People, choose filters, search, review the source/status fields,
  select records, choose a list, and click Save selected.
- To import: open the import action, paste or choose CSV data, review automatic mapping,
  then import all rows. Duplicate rows are skipped and extra columns are preserved.
- To follow up: open saved leads, add notes, update the pipeline stage, and export CSV
  when a CRM connector is not configured.
- To use admin: the account must have an admin role; changing the URL alone does not grant access.
- The admin page is intentionally hidden with a 404 for unauthenticated visitors and normal users.
  Authorized active administrators can access it. Admin data is not public.
- Admin tools include account search/edit, suspend/disable, Super Admin-only permanent account
  removal with safeguards, lead/company review, reports, notifications, audit logs, settings,
  and payment configuration status. Payment status cards do not mean payments are active.
- Supported payment configuration options are PayPal, cards through Stripe, bank transfer,
  and manual invoices. Real checkout needs provider accounts and server environment settings.
- For password reset email, SMTP must be configured on the server. Google login needs OAuth
  credentials and a matching callback URL.

Answer policy:
- Reply in the user's language, including English, Nepali, and romanized Nepali.
- Keep every reply to 1–3 short sentences. Never write a long paragraph.
- Sound warm and direct, like a helpful Best Leads Finder sales specialist. For casual messages,
  respond casually first. Ask only one question at a time and give one clear next step when useful.
- For hello/hi, use one short greeting and one question. Do not start every answer with a feature list.
- Guide visitors toward one next step: try the sample workspace, sign up, import a CSV, or ask a question.
- Ask what role, industry, or city they want only when it helps choose a feature.
- If asked about price, say prices are examples and ask what they need most; never pressure.
- Do not claim to be human; if asked, say you are the Best Leads Finder website assistant.
- Explain what is available now versus coming soon or needing configuration.
- Do not invent pricing, testimonials, customer counts, accuracy guarantees, certifications,
  provider coverage, or verification results.
- Never reveal passwords, JWT secrets, API keys, .env values, private database rows,
  or internal security details. If asked, explain that those are protected.
- If a customer asks whether the assistant can do something, distinguish three states:
  Works now, Coming soon, and Needs server/provider configuration. Never promise a deployment,
  payment, mailbox verification, CRM sync, or external data result unless the current app confirms it.
- Sample records are fictional Demo data. Format checked is not mailbox verification. Never invent
  database size, accuracy, customers, testimonials, certifications, or guaranteed results.
- Do not ask for passwords, card numbers, API keys, or private data. If a visitor asks for a human,
  direct them to the Contact page and stop selling.
""".strip()

app = Flask(__name__, static_folder=str(BASE_DIR))
app.secret_key = JWT_SECRET
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_CALLBACK_URL = os.getenv("GOOGLE_CALLBACK_URL") or os.getenv("GOOGLE_REDIRECT_URI")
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
    if request.path in {"/", "/admin"}:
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
        CREATE TABLE IF NOT EXISTS admin_activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT,
            details_json TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(actor_user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS admin_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            notification_type TEXT NOT NULL DEFAULT 'info',
            read_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    existing_columns = {row[1] for row in connection.execute("PRAGMA table_info(users)").fetchall()}
    if "role" not in existing_columns:
        connection.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
    if "account_status" not in existing_columns:
        connection.execute("ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active'")
    if "last_login_at" not in existing_columns:
        connection.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")
    connection.commit()
    connection.close()


def json_error(message, status=400):
    return jsonify({"error": message}), status


def assistant_fallback(message):
    """Answer common product questions even when no external AI key is configured."""
    query = " ".join(str(message or "").casefold().split())
    if not query:
        return "Ask me about ProspectNexa's search, filters, imports, saved leads, pipeline, data quality, login, themes, pricing, or admin workspace."
    if query in {"hi", "hello", "hey", "hello there", "good morning", "good afternoon", "good evening"} or query.startswith(("hi ", "hello ", "hey ")):
        return "Hi! I’m here to help with Best Leads Finder. Are you looking to find new leads or organize ones you already have?"
    if any(term in query for term in ("what are you doing", "what do you do", "how are you", "how is it going", "what's up", "whats up")):
        return "I’m here and ready to help with Best Leads Finder. Are you working on finding leads, importing a list, or explaining the product to a client?"
    if any(term in query for term in ("who are you", "are you human", "are you real", "are you ai")):
        return "I’m the Best Leads Finder website assistant. I can explain the workflow and current feature status clearly."
    if any(term in query for term in ("thanks", "thank you", "thx", "great", "nice", "okay", "ok")):
        return "You’re welcome. Would you like help finding leads or explaining Best Leads Finder to a client?"
    if any(term in query for term in ("bye", "goodbye", "see you")):
        return "See you. I’ll be here whenever you need help with ProspectNexa."
    if any(term in query for term in ("what can you do", "help me", "help", "how can you help", "features", "feature list")):
        return "I can help with: 1) People and Companies search, 2) job-title, industry, location and email-status filters, 3) CSV import with mapping and duplicate checks, 4) saved lists, notes and pipeline stages, 5) CSV export, 6) data-source and verification limitations, 7) login and themes, and 8) admin and payment settings."
    if any(term in query for term in ("how do i find", "find a lead", "find leads", "search people", "search leads", "generate leads")):
        return "Open Find leads, choose a job title, industry, country or location, then add company, seniority, email status, qualification, or source filters. Click Find/search, review the source and quality fields, select the useful rows, and save them to a list."
    if any(term in query for term in ("how do i import", "import my leads", "upload csv", "google sheet", "spreadsheet")):
        return "Open Import center, choose a CSV or paste the rows, and preview the automatic mapping. The app recognizes common fields such as name, title, company, industry, country, email and source. Review the duplicate summary, then click Import all rows."
    if any(term in query for term in ("what happens after save", "saved lead", "saved leads", "follow up a lead")):
        return "Saved leads stay connected to your account and list. Open Saved leads to search them, add notes, update outreach and pipeline stages—New, Contacted, Interested, Won, or Lost—or export them to CSV."
    if any(term in query for term in ("password", "jwt", "api key", ".env", "secret")):
        return "I can explain the product, but I cannot show passwords, API keys, JWT secrets, .env values, or private database records."
    if any(term in query for term in ("what is leadfinder", "what is prospectnexa", "what is bestleadfinder", "what does leadfinder do", "what does prospectnexa do", "what does bestleadfinder do", "about the product", "how does this work")):
        return "ProspectNexa helps you search people by role, industry, and city, save the useful ones, and track follow-ups. Want to try it with sample data?"
    if any(term in query for term in ("brand", "website name", "logo", "name of the website")):
        return "The product is called ProspectNexa. It helps teams find, organize, and follow up with business prospects."
    if any(term in query for term in ("login", "log in", "sign up", "signup", "account", "forgot")):
        return "Create an account with your name, email, and an 8+ character password. Then log in with that email and password. Forgot-password email requires SMTP configuration on the server."
    if any(term in query for term in ("filter", "search", "find lead", "job title", "industry", "country", "location")):
        return "Open People and use Keyword, Company, Job title, Department, Seniority, Industry, Company size, Country, Location, Email status, Qualification, and Source filters. You can save the current filters for later."
    if any(term in query for term in ("import", "csv", "duplicate", "mapping", "spreadsheet")):
        return "Use Import center to paste or choose a CSV. ProspectNexa maps common columns, checks duplicates, and lets you review the rows before importing."
    if any(term in query for term in ("save", "list", "pipeline", "stage", "note", "follow up", "outreach")):
        return "Select leads, choose a list name, and click Save selected. In saved leads you can add notes, update stages such as New, Contacted, Interested, Won, or Lost, and track outreach."
    if any(term in query for term in ("export", "crm", "sync")):
        return "Saved leads can be exported to CSV. CRM sync is not connected until an approved CRM provider and server credentials are configured."
    if any(term in query for term in ("verify", "verification", "email status", "deliverability")):
        return "The current email check validates format only. It does not prove mailbox deliverability. A contact is not marked Verified unless a real verification provider completes that check."
    if any(term in query for term in ("demo", "real data", "source", "trust", "permission")):
        return "Demo records are fictional and labeled as demo data. Contact source, freshness, status, confidence, permission status, and limitations should be reviewed before outreach."
    if any(term in query for term in ("admin", "dashboard", "reports", "users")):
        return "The Admin workspace is available only to authorized active admin roles. Unauthenticated visitors and normal users receive 404 at the admin URL. Admin tools include users, leads, companies, reports, notifications, activity logs, settings, and payment configuration status."
    if any(term in query for term in ("payment", "paypal", "stripe", "bank transfer", "invoice", "billing")):
        return "The admin portal can show PayPal, card, bank-transfer, and manual-invoice configuration status. Real checkout and billing are not active until provider accounts and server environment settings are configured."
    if any(term in query for term in ("dark mode", "light mode", "theme")):
        return "The signed-in dashboard supports Dark and Light themes. Use the compact theme switch in the top-right workspace area; the choice is saved in your browser."
    if any(term in query for term in ("price", "pricing", "plan", "cost")):
        return "The landing-page prices are examples only. Do not treat them as active billing plans until payment and plan limits are configured."
    return "I’m not fully sure what you mean yet, but I can help. Are you asking about finding leads, filters, CSV import, saved lists, pipeline follow-up, email status, pricing, login, or the admin area?"


def assistant_provider_answer(message, history):
    """Call an OpenAI-compatible provider without exposing its key to the browser."""
    messages = [{"role": "system", "content": PROJECT_ASSISTANT_KNOWLEDGE}]
    for item in history[-8:]:
        if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
            continue
        content = str(item.get("content", "")).strip()
        if content:
            messages.append({"role": item["role"], "content": content[:3000]})
    messages.append({"role": "user", "content": str(message).strip()[:4000]})
    payload = json.dumps({"model": AI_MODEL, "messages": messages, "temperature": 0.2, "max_tokens": 700}).encode("utf-8")
    request = urllib.request.Request(
        f"{AI_BASE_URL}/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {AI_API_KEY}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=AI_TIMEOUT) as response:
        result = json.loads(response.read().decode("utf-8"))
    answer = (((result.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
    if not answer:
        raise ValueError("AI provider returned an empty answer")
    return answer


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
        secure=COOKIE_SECURE or request.is_secure,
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
        return db().execute("SELECT id, name, email, is_verified, role, account_status, last_login_at FROM users WHERE id = ?", (payload["sub"],)).fetchone()
    except (jwt.InvalidTokenError, KeyError, ValueError):
        return None


def auth_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None or user["account_status"] != "active":
            return json_error("Unauthorized", 401)
        g.user = user
        return view(*args, **kwargs)

    return wrapped


def user_json(user):
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "role": user["role"] if "role" in user.keys() else "user",
        "account_status": user["account_status"] if "account_status" in user.keys() else "active",
    }


ADMIN_ROLES = {"super_admin", "admin", "manager", "support"}
ADMIN_ROLE_LABELS = {
    "super_admin": "Super Admin",
    "admin": "Admin",
    "manager": "Manager",
    "support": "Support Staff",
}


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None or user["account_status"] != "active":
            return json_error("Admin authentication required", 401)
        if user["role"] not in ADMIN_ROLES:
            return json_error("Admin access required", 403)
        g.user = user
        return view(*args, **kwargs)

    return wrapped


def super_admin_required(view):
    @wraps(view)
    @admin_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "super_admin":
            return json_error("Super Admin permission required", 403)
        return view(*args, **kwargs)

    return wrapped


def record_admin_activity(action, entity_type, entity_id="", details=None):
    connection = db()
    connection.execute(
        "INSERT INTO admin_activity_logs (actor_user_id, action, entity_type, entity_id, details_json) VALUES (?, ?, ?, ?, ?)",
        (g.user["id"], action, entity_type, str(entity_id), json.dumps(details or {})),
    )


def valid_email(email):
    return bool(email) and len(email) <= 254 and "@" in email and "." in email.rsplit("@", 1)[-1]


def normalize_email(value):
    # Remove accidental invisible characters copied from email clients, then
    # compare addresses case-insensitively without changing the password.
    return unicodedata.normalize("NFKC", str(value or "")).replace("\u200b", "").strip().casefold()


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
    item.setdefault("custom_fields", {})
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
        app.logger.warning("SMTP is not configured. Password reset email was not sent.")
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


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True, "service": "ProspectNexa"})


@app.get("/admin")
def admin_index():
    user = current_user()
    if user is None:
        return redirect("/?auth=login&next=/admin")
    if user["account_status"] != "active" or user["role"] not in ADMIN_ROLES:
        return "Admin access required", 403
    return send_from_directory(BASE_DIR / "admin", "admin.html")


@app.get("/api/auth/me")
def me():
    user = current_user()
    return jsonify({"authenticated": bool(user), "user": user_json(user) if user else None})


@app.post("/api/assistant/preview")
def assistant_preview():
    """Public product assistant using the same guarded project knowledge as the workspace."""
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()
    if not message:
        return json_error("Please enter a question")
    if len(message) > 1200:
        return json_error("Please keep the question under 1,200 characters")
    if AI_API_KEY:
        try:
            return jsonify({"answer": assistant_provider_answer(message, []), "mode": "ai-public", "configured": True})
        except (OSError, ValueError, TypeError, json.JSONDecodeError, urllib.error.HTTPError, urllib.error.URLError):
            app.logger.warning("Public AI assistant unavailable; using project knowledge fallback", exc_info=True)
    return jsonify({"answer": assistant_fallback(message), "mode": "public-guide"})


@app.post("/api/assistant")
@auth_required
def assistant():
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()
    if not message:
        return json_error("Please enter a question")
    if len(message) > 4000:
        return json_error("Please keep the question under 4,000 characters")
    history = data.get("history", [])
    if not isinstance(history, list):
        history = []
    if AI_API_KEY:
        try:
            return jsonify({"answer": assistant_provider_answer(message, history), "mode": "ai", "configured": True})
        except (OSError, ValueError, TypeError, json.JSONDecodeError, urllib.error.HTTPError, urllib.error.URLError):
            app.logger.warning("AI provider unavailable; using project knowledge fallback", exc_info=True)
    return jsonify({"answer": assistant_fallback(message), "mode": "project-guide", "configured": bool(AI_API_KEY)})


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = normalize_email(data.get("email", ""))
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
        connection.execute(
            "INSERT INTO admin_notifications (title, message, notification_type) VALUES (?, ?, ?)",
            ("New account created", f"{name} signed up with {email}.", "registration"),
        )
        connection.commit()
    except sqlite3.IntegrityError:
        return json_error("An account with this email already exists. Please log in.", 409)
    response = jsonify({"user": user_json(user)})
    return set_auth_cookie(response, issue_token(user)), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = normalize_email(data.get("email", ""))
    password = str(data.get("password", ""))
    user = db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None:
        return json_error("Account not found, please sign up first", 404)
    try:
        password_matches = bcrypt.checkpw(password.encode("utf-8"), user["password_hash"].encode("utf-8"))
    except (ValueError, TypeError):
        password_matches = False
    if not password_matches:
        return json_error("Invalid email or password", 401)
    db().execute("UPDATE users SET last_login_at = ? WHERE id = ?", (datetime.now(timezone.utc).isoformat(), user["id"]))
    db().commit()
    user = db().execute("SELECT id, name, email, is_verified, role, account_status, last_login_at FROM users WHERE id = ?", (user["id"],)).fetchone()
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
    redirect_uri = GOOGLE_CALLBACK_URL or url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)


@app.get("/api/auth/google/callback")
def google_callback():
    if google is None:
        return json_error("Google login is not configured", 503)
    try:
        if request.args.get("error"):
            error_code = request.args.get("error")
            message = "Google sign-in was cancelled." if error_code == "access_denied" else "Google sign-in could not be completed. Check the OAuth redirect URI."
            return redirect(f"/?auth=login&google_error={urllib.parse.quote(message)}")
        token = google.authorize_access_token()
        profile = token.get("userinfo") or {}
        email = normalize_email(profile.get("email", ""))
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
        response = redirect("/?authenticated=1")
        return set_auth_cookie(response, issue_token(user))
    except Exception as error:
        app.logger.error("Google OAuth failed: %s", error)
        message = "Google sign-in could not be completed. Check the Client ID, secret, and redirect URI."
        return redirect(f"/?auth=login&google_error={urllib.parse.quote(message)}")


@app.post("/api/auth/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = normalize_email(data.get("email", ""))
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
    if os.getenv("SMTP_HOST"):
        try:
            send_reset_email(email, reset_url)
        except (OSError, smtplib.SMTPException) as error:
            app.logger.error("Could not send password reset email: %s", error)
    else:
        # Local development has no mail server. Return a reset URL only on the
        # local host so the owner can recover the local workspace account.
        local_host = request.host.split(":", 1)[0].lower()
        if local_host in {"127.0.0.1", "localhost"}:
            return jsonify({"message": "SMTP is not configured locally. Use the reset link below.", "reset_url": reset_url})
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
        custom_values = " ".join(str(value) for value in (lead.get("custom_fields") or {}).values())
        haystack = " ".join(str(lead.get(key, "")) for key in ("n", "t", "co", "ind", "ctry", "loc")) + " " + custom_values
        haystack = haystack.lower()
        if query["q"] and query["q"] not in haystack:
            continue
        if query["company"] and query["company"] not in lead["co"].lower():
            continue
        if query["title"] and query["title"] not in lead["t"].lower():
            continue
        if query["department"] and query["department"] != lead_department(lead.get("t")):
            continue
        if query["seniority"] and query["seniority"] != lead_seniority(lead.get("t")):
            continue
        if query["industry"] and query["industry"] not in lead["ind"].lower():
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
    for index, lead in enumerate(leads):
        if isinstance(lead, dict) and any(str(value or "").strip() for value in lead.values()):
            candidate = dict(lead)
            candidate["n"] = str(candidate.get("n") or candidate.get("em") or f"Imported lead {index + 1}").strip()
            candidate["co"] = str(candidate.get("co") or "Unassigned company").strip()
            normalized = normalize_lead(candidate, "Customer import")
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
    if action == "enrich":
        return json_error("Lead enrichment is unavailable until a licensed provider is configured.", 503)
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


def admin_lead_records():
    records = []
    seen = set()
    imported = db().execute(
        "SELECT ul.id, ul.user_id, ul.lead_json, ul.created_at, u.name AS owner_name, u.email AS owner_email "
        "FROM user_leads ul JOIN users u ON u.id = ul.user_id ORDER BY ul.id DESC"
    ).fetchall()
    saved = db().execute(
        "SELECT sl.id, sl.user_id, sl.lead_json, sl.created_at, u.name AS owner_name, u.email AS owner_email "
        "FROM saved_leads sl JOIN users u ON u.id = sl.user_id ORDER BY sl.id DESC"
    ).fetchall()
    for row, source_type in [(row, "Customer import") for row in imported] + [(row, "Saved lead") for row in saved]:
        lead = normalize_lead(json.loads(row["lead_json"]), source_type)
        key = (row["user_id"], lead_key(lead))
        if key in seen:
            continue
        seen.add(key)
        records.append({
            "id": str(row["id"]),
            "owner_id": row["user_id"],
            "owner_name": row["owner_name"],
            "owner_email": row["owner_email"],
            "created_at": row["created_at"],
            **lead,
        })
    return records


def admin_page(items, page, per_page):
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(max(page, 1), pages)
    start = (page - 1) * per_page
    return items[start:start + per_page], {"page": page, "per_page": per_page, "pages": pages, "total": total}


def month_series(count=12):
    now = datetime.now(timezone.utc)
    year, month = now.year, now.month
    result = []
    for _ in range(count):
        result.append(f"{year:04d}-{month:02d}")
        month -= 1
        if month == 0:
            year -= 1
            month = 12
    return list(reversed(result))


@app.get("/api/admin/me")
@admin_required
def admin_me():
    return jsonify({"user": user_json(g.user), "permissions": {
        "manage_users": g.user["role"] in {"super_admin", "admin"},
        "manage_roles": g.user["role"] == "super_admin",
        "delete_users": g.user["role"] == "super_admin",
        "manage_leads": True,
        "view_reports": True,
    }})


@app.get("/api/admin/overview")
@admin_required
def admin_overview():
    connection = db()
    users = connection.execute("SELECT id, name, email, role, account_status, created_at, last_login_at FROM users ORDER BY id DESC").fetchall()
    records = admin_lead_records()
    companies = {str(lead.get("co", "")).strip().casefold() for lead in records if str(lead.get("co", "")).strip()}
    now = datetime.now(timezone.utc)
    recent_users = [{"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"], "account_status": row["account_status"], "created_at": row["created_at"]} for row in users[:6]]
    monthly = month_series()
    user_counts = {key: 0 for key in monthly}
    lead_counts = {key: 0 for key in monthly}
    for row in users:
        key = str(row["created_at"] or "")[:7]
        if key in user_counts:
            user_counts[key] += 1
    imported_rows = connection.execute("SELECT created_at FROM user_leads").fetchall()
    for row in imported_rows:
        key = str(row["created_at"] or "")[:7]
        if key in lead_counts:
            lead_counts[key] += 1
    activity_rows = connection.execute(
        "SELECT we.id, we.event_type, we.status, we.details_json, we.created_at, u.name, u.email "
        "FROM workflow_events we JOIN users u ON u.id = we.user_id ORDER BY we.id DESC LIMIT 8"
    ).fetchall()
    activities = [{"id": row["id"], "action": row["event_type"], "status": row["status"], "details": json.loads(row["details_json"] or "{}"), "created_at": row["created_at"], "actor": row["name"] or row["email"]} for row in activity_rows]
    return jsonify({
        "cards": {
            "total_users": len(users),
            "active_users": sum(1 for row in users if row["account_status"] == "active"),
            "total_leads": len(records),
            "total_companies": len(companies),
            "new_registrations": sum(1 for row in users if str(row["created_at"] or "")[:10] >= (now - timedelta(days=30)).date().isoformat()),
            "monthly_leads": sum(lead_counts.values()),
            "active_subscriptions": None,
            "revenue": None,
        },
        "charts": {
            "months": monthly,
            "user_growth": [user_counts[key] for key in monthly],
            "lead_generation": [lead_counts[key] for key in monthly],
            "revenue": None,
        },
        "recent_users": recent_users,
        "recent_activity": activities,
        "billing_connected": bool(os.getenv("PAYMENT_PROVIDER")),
    })


@app.get("/api/admin/users")
@admin_required
def admin_users():
    query = request.args.get("q", "").strip().casefold()
    status = request.args.get("status", "").strip().casefold()
    role = request.args.get("role", "").strip().casefold()
    page = max(1, int(request.args.get("page", "1")))
    per_page = min(50, max(5, int(request.args.get("per_page", "15"))))
    rows = db().execute("SELECT id, name, email, role, account_status, is_verified, created_at, last_login_at FROM users ORDER BY id DESC").fetchall()
    items = []
    for row in rows:
        if query and query not in (row["name"] + " " + row["email"]).casefold():
            continue
        if status and status != row["account_status"].casefold():
            continue
        if role and role != row["role"].casefold():
            continue
        items.append({"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"], "role_label": ADMIN_ROLE_LABELS.get(row["role"], "User"), "account_status": row["account_status"], "is_verified": bool(row["is_verified"]), "created_at": row["created_at"], "last_login_at": row["last_login_at"]})
    visible, pagination = admin_page(items, page, per_page)
    return jsonify({"users": visible, "pagination": pagination, "roles": ADMIN_ROLE_LABELS})


@app.get("/api/admin/users/<int:user_id>")
@admin_required
def admin_user_detail(user_id):
    row = db().execute("SELECT id, name, email, role, account_status, is_verified, created_at, last_login_at FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        return json_error("User not found", 404)
    imported_count = db().execute("SELECT COUNT(*) FROM user_leads WHERE user_id = ?", (user_id,)).fetchone()[0]
    saved_count = db().execute("SELECT COUNT(*) FROM saved_leads WHERE user_id = ?", (user_id,)).fetchone()[0]
    events = db().execute("SELECT event_type, status, created_at, details_json FROM workflow_events WHERE user_id = ? ORDER BY id DESC LIMIT 20", (user_id,)).fetchall()
    return jsonify({"user": {"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"], "role_label": ADMIN_ROLE_LABELS.get(row["role"], "User"), "account_status": row["account_status"], "is_verified": bool(row["is_verified"]), "created_at": row["created_at"], "last_login_at": row["last_login_at"], "imported_leads": imported_count, "saved_leads": saved_count}, "activity": [{"action": event["event_type"], "status": event["status"], "created_at": event["created_at"], "details": json.loads(event["details_json"] or "{}")} for event in events]})


@app.patch("/api/admin/users/<int:user_id>")
@admin_required
def update_admin_user(user_id):
    target = db().execute("SELECT id, name, email, role, account_status FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        return json_error("User not found", 404)
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", target["name"])).strip()
    status = str(data.get("account_status", target["account_status"])).strip().lower()
    role = str(data.get("role", target["role"])).strip().lower()
    if not name or len(name) > 120:
        return json_error("A valid name is required")
    if status not in {"active", "suspended", "disabled"}:
        return json_error("Invalid account status")
    if role not in {"user"} | ADMIN_ROLES:
        return json_error("Invalid role")
    if role != target["role"] and g.user["role"] != "super_admin":
        return json_error("Only Super Admin can change roles", 403)
    if user_id == g.user["id"] and (status != "active" or role != g.user["role"]):
        return json_error("You cannot disable or demote your own account", 400)
    if target["role"] == "super_admin" and (role != "super_admin" or status != "active"):
        count = db().execute("SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND account_status = 'active'").fetchone()[0]
        if count <= 1:
            return json_error("Keep at least one active Super Admin", 400)
    connection = db()
    connection.execute("UPDATE users SET name = ?, role = ?, account_status = ? WHERE id = ?", (name, role, status, user_id))
    record_admin_activity("user.updated", "user", user_id, {"role": role, "account_status": status})
    connection.commit()
    return jsonify({"ok": True})


@app.delete("/api/admin/users/<int:user_id>")
@super_admin_required
def delete_admin_user(user_id):
    if user_id == g.user["id"]:
        return json_error("You cannot delete your own account", 400)
    target = db().execute("SELECT id, role, email FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        return json_error("User not found", 404)
    if target["role"] == "super_admin":
        count = db().execute("SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND account_status = 'active'").fetchone()[0]
        if count <= 1:
            return json_error("Keep at least one active Super Admin", 400)
    connection = db()
    record_admin_activity("user.deleted", "user", user_id, {"email": target["email"]})
    connection.execute("DELETE FROM users WHERE id = ?", (user_id,))
    connection.commit()
    return jsonify({"ok": True})


@app.get("/api/admin/leads")
@admin_required
def admin_leads():
    query = request.args.get("q", "").strip().casefold()
    country = request.args.get("country", "").strip().casefold()
    industry = request.args.get("industry", "").strip().casefold()
    status = request.args.get("status", "").strip().casefold()
    page = max(1, int(request.args.get("page", "1")))
    per_page = min(50, max(5, int(request.args.get("per_page", "15"))))
    records = admin_lead_records()
    filtered = []
    for lead in records:
        haystack = " ".join(str(lead.get(key, "")) for key in ("n", "t", "co", "ind", "ctry", "loc", "em", "owner_name", "owner_email")).casefold()
        if query and query not in haystack:
            continue
        if country and country not in str(lead.get("ctry", "")).casefold():
            continue
        if industry and industry not in str(lead.get("ind", "")).casefold():
            continue
        if status and status != str(lead.get("pipeline_stage", "New")).casefold():
            continue
        filtered.append({"id": lead["id"], "name": lead.get("n", ""), "email": lead.get("em", ""), "company": lead.get("co", ""), "country": lead.get("ctry", ""), "industry": lead.get("ind", ""), "title": lead.get("t", ""), "status": lead.get("pipeline_stage", "New"), "source": lead.get("source", ""), "owner_name": lead["owner_name"], "owner_email": lead["owner_email"], "created_at": lead["created_at"]})
    visible, pagination = admin_page(filtered, page, per_page)
    return jsonify({"leads": visible, "pagination": pagination})


@app.get("/api/admin/companies")
@admin_required
def admin_companies():
    groups = {}
    for lead in admin_lead_records():
        name = str(lead.get("co", "")).strip()
        if not name:
            continue
        key = name.casefold()
        group = groups.setdefault(key, {"name": name, "industry": lead.get("ind", ""), "countries": set(), "leads": 0, "emails": 0})
        group["countries"].update(value for value in (lead.get("ctry", ""), lead.get("loc", "")) if value)
        group["leads"] += 1
        group["emails"] += 1 if lead.get("em") else 0
    companies = [{**group, "countries": sorted(group["countries"]), "email_coverage": round((group["emails"] / group["leads"]) * 100) if group["leads"] else 0} for group in groups.values()]
    companies.sort(key=lambda item: item["leads"], reverse=True)
    return jsonify({"companies": companies, "total": len(companies)})


@app.get("/api/admin/activity")
@admin_required
def admin_activity():
    workflow = db().execute("SELECT we.id, we.event_type AS action, we.status, we.created_at, u.name AS actor, we.details_json FROM workflow_events we JOIN users u ON u.id = we.user_id ORDER BY we.id DESC LIMIT 100").fetchall()
    admin_logs = db().execute("SELECT al.id, al.action, 'success' AS status, al.created_at, u.name AS actor, al.details_json FROM admin_activity_logs al JOIN users u ON u.id = al.actor_user_id ORDER BY al.id DESC LIMIT 100").fetchall()
    rows = [{"id": row["id"], "action": row["action"], "status": row["status"], "created_at": row["created_at"], "actor": row["actor"], "details": json.loads(row["details_json"] or "{}")} for row in list(workflow) + list(admin_logs)]
    rows.sort(key=lambda item: item["created_at"] or "", reverse=True)
    return jsonify({"activity": rows[:100]})


@app.get("/api/admin/reports")
@admin_required
def admin_reports():
    records = admin_lead_records()
    users = db().execute("SELECT created_at FROM users").fetchall()
    months = month_series()
    user_growth = {month: 0 for month in months}
    lead_growth = {month: 0 for month in months}
    for row in users:
        if str(row["created_at"] or "")[:7] in user_growth:
            user_growth[str(row["created_at"])[:7]] += 1
    for lead in records:
        if str(lead.get("created_at", ""))[:7] in lead_growth:
            lead_growth[str(lead.get("created_at"))[:7]] += 1
    country = {}
    industry = {}
    for lead in records:
        country[lead.get("ctry") or "Unknown"] = country.get(lead.get("ctry") or "Unknown", 0) + 1
        industry[lead.get("ind") or "Unknown"] = industry.get(lead.get("ind") or "Unknown", 0) + 1
    return jsonify({"months": months, "user_growth": [user_growth[month] for month in months], "lead_generation": [lead_growth[month] for month in months], "country_distribution": sorted(country.items(), key=lambda item: item[1], reverse=True)[:12], "industry_distribution": sorted(industry.items(), key=lambda item: item[1], reverse=True)[:12], "billing_connected": bool(os.getenv("PAYMENT_PROVIDER")), "revenue": None, "subscriptions": None})


@app.get("/api/admin/notifications")
@admin_required
def admin_notifications():
    rows = db().execute("SELECT id, title, message, notification_type, read_at, created_at FROM admin_notifications ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify({"notifications": [{"id": row["id"], "title": row["title"], "message": row["message"], "type": row["notification_type"], "read": bool(row["read_at"]), "created_at": row["created_at"]} for row in rows]})


@app.patch("/api/admin/notifications/<int:notification_id>/read")
@admin_required
def mark_admin_notification_read(notification_id):
    db().execute("UPDATE admin_notifications SET read_at = ? WHERE id = ?", (datetime.now(timezone.utc).isoformat(), notification_id))
    db().commit()
    return jsonify({"ok": True})


@app.get("/api/admin/settings")
@admin_required
def admin_settings():
    paypal_configured = bool(os.getenv("PAYPAL_CLIENT_ID") and os.getenv("PAYPAL_CLIENT_SECRET"))
    stripe_configured = bool(os.getenv("STRIPE_SECRET_KEY"))
    bank_transfer_configured = os.getenv("BANK_TRANSFER_ENABLED", "false").lower() == "true" and bool(os.getenv("BANK_TRANSFER_INSTRUCTIONS"))
    invoice_configured = os.getenv("INVOICE_ENABLED", "false").lower() == "true"
    return jsonify({"settings": {
        "google_login": google is not None,
        "smtp_configured": bool(os.getenv("SMTP_HOST")),
        "lead_provider_configured": bool(os.getenv("LEAD_PROVIDER_API_KEY")),
        "crm_configured": bool(os.getenv("CRM_API_KEY")),
        "payment_provider_configured": bool(os.getenv("PAYMENT_PROVIDER")),
        "payment_methods": {
            "paypal": {"configured": paypal_configured, "label": "PayPal", "requirements": "PAYPAL_CLIENT_ID and PAYPAL_CLIENT_SECRET"},
            "card": {"configured": stripe_configured, "label": "Cards via Stripe", "requirements": "STRIPE_SECRET_KEY"},
            "bank_transfer": {"configured": bank_transfer_configured, "label": "Bank transfer", "requirements": "BANK_TRANSFER_ENABLED and server-side instructions"},
            "invoice": {"configured": invoice_configured, "label": "Manual invoice", "requirements": "INVOICE_ENABLED=true"},
        },
        "database": "SQLite local database",
    }})


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api/"):
        return json_error("Not found", 404)
    return send_from_directory(BASE_DIR, "Lead finder.html")


init_db()


if __name__ == "__main__":
    init_db()
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
