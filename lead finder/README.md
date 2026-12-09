# ProspectNexa

This project now uses a Flask + SQLite backend for authentication and protected lead data.

## Run locally

```powershell
python -m pip install -r requirements.txt
python server.py
```

Open `http://127.0.0.1:5000/` in the browser. Do not open `Lead finder.html` directly, because the auth API is served by Flask.

## Configuration

Copy `.env.example` to `.env` if needed. The current local `.env` contains a generated `JWT_SECRET`; keep it private. Set `COOKIE_SECURE=true` when serving over HTTPS. Add the optional `SMTP_*` values to send real password-reset emails. Without SMTP, the reset URL is logged by the server for local development.

The SQLite database is created automatically as `leadfinder.sqlite3` and is excluded from version control.

For Google sign-in, create a Google OAuth web client, add `http://127.0.0.1:5000/api/auth/google/callback` as an authorized redirect URI, then put the client ID and secret in `.env`. The button stays disabled by configuration message until those values are present.

## Data and production connectors

The current records are intentionally labeled `Demo sample` and their email state is only a format check. For a sellable deployment, set `LEAD_DATA_MODE` and connect a licensed/permissioned provider through `LEAD_PROVIDER` and `LEAD_PROVIDER_API_KEY`, or use customer imports. The UI exposes source, last-updated date, verification status, confidence, permission status, and limitations so demo data is not presented as verified production data.

The workflow now supports qualify → enrich → verify → save → export → outreach tracking. CRM sync is intentionally shown as unavailable until an approved CRM connector is configured through `CRM_PROVIDER` and `CRM_API_KEY`.
