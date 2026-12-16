# ProspectNexa

This project now uses a Flask + SQLite backend for authentication and protected lead data.

## Run locally

```powershell
python -m pip install -r requirements.txt
python server.py
```

Open `http://127.0.0.1:5000/` in the browser. Do not open `Lead finder.html` directly, because the auth API is served by Flask.

## Admin panel

Create or promote an administrator account once from the project folder:

```powershell
python create_admin.py
```

Then open `http://127.0.0.1:5000/admin`. The admin panel uses the same Flask server, JWT cookie, and SQLite database. Admin API access is enforced on the backend; a normal user cannot open admin data by changing the URL.

## Local password recovery

If SMTP is not configured, password-reset emails are unavailable. From the project folder, run `python reset_password.py` to set a new password for an existing local account. The helper prompts for the account email and hides password input in the terminal. Do not use it against a shared or production database.

## Configuration

Copy `.env.example` to `.env` if needed. The current local `.env` contains a generated `JWT_SECRET`; keep it private. Authentication cookies are marked secure automatically on HTTPS. Configure the `SMTP_*` values to enable password-reset emails; without SMTP, the reset form reports that email is not configured.

The SQLite database is created automatically as `leadfinder.sqlite3` and is excluded from version control.

## Before inviting real users

Render's free service filesystem is not persistent. The SQLite database stored beside the app can be lost when the service restarts or redeploys. Use a managed persistent database before relying on saved accounts or leads. Also replace the placeholder contact email in the landing page and configure SMTP before offering password resets.

For Google sign-in, create a Google OAuth web client, add `http://127.0.0.1:5000/api/auth/google/callback` as an authorized redirect URI, then put the client ID and secret in `.env`. The button stays disabled by configuration message until those values are present.

## Data and production connectors

The current records are intentionally labeled `Demo sample` and their email state is only a format check. For a sellable deployment, set `LEAD_DATA_MODE` and connect a licensed/permissioned provider through `LEAD_PROVIDER` and `LEAD_PROVIDER_API_KEY`, or use customer imports. The UI exposes source, last-updated date, verification status, confidence, permission status, and limitations so demo data is not presented as verified production data.

The workflow supports qualify → format-check → save → export → manual outreach tracking. Enrichment, email sending, calendar, calling, and CRM sync stay unavailable until their approved providers are configured; format-checking does not verify mailbox deliverability.

The Companies view groups the current people results. Tasks, meetings, conversations, and calls provide basic manual follow-up guidance through saved leads; they do not create external tasks, schedule meetings, send messages, or place calls.

## Project assistant

After logging in, open **Ask project assistant** from the workspace navigation. It can explain the current LeadFinder workflow, filters, imports, saved leads, data-status rules, authentication, and admin workspace. Without an AI key it uses the built-in project guide. For broader client questions, add these values to the server `.env` and restart Flask:

```text
AI_API_KEY=your-server-side-key
AI_BASE_URL=https://api.openai.com/v1
AI_MODEL=gpt-4o-mini
```

The key is used only by `/api/assistant`; it is never sent to the browser. Test it by logging in, opening the assistant, and asking: `How do I import CSV leads and save them into a list?`.

## Render deployment

The repository includes `render.yaml` for a Python Web Service. Render should use `pip install -r requirements.txt` as the build command and `gunicorn --bind 0.0.0.0:$PORT server:app` as the start command. Set the secret values in Render Environment Variables; never commit `.env`.

The default Blueprint uses SQLite for a demo deployment. Render's free filesystem is ephemeral, so imported leads and accounts can disappear after a restart or redeploy. For public use, attach a paid persistent disk and set `DATABASE_PATH` to a file under its mount path, or migrate the app to Render Postgres before inviting real users. Render documents both the Gunicorn setup and this storage limitation in its deployment guidance.
