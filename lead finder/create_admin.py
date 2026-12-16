import os
import sqlite3
from getpass import getpass
from pathlib import Path

import bcrypt
from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
DATABASE_PATH = os.getenv("DATABASE_PATH", str(BASE_DIR / "leadfinder.sqlite3"))


def main():
    email = input("Admin account email: ").strip().casefold()
    if not email or "@" not in email:
        raise SystemExit("Enter a valid email address.")
    password = getpass("Admin password (minimum 8 characters): ")
    if len(password) < 8:
        raise SystemExit("Password must be at least 8 characters.")
    if password != getpass("Confirm admin password: "):
        raise SystemExit("Passwords do not match.")

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    columns = {row[1] for row in connection.execute("PRAGMA table_info(users)").fetchall()}
    if "role" not in columns:
        connection.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
    if "account_status" not in columns:
        connection.execute("ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active'")
    user = connection.execute("SELECT id, name, email FROM users WHERE email = ?", (email,)).fetchone()
    if user:
        connection.execute("UPDATE users SET role = 'super_admin', account_status = 'active' WHERE id = ?", (user["id"],))
        message = "Existing account promoted to Super Admin."
    else:
        name = input("Admin name: ").strip() or "ProspectNexa Admin"
        password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        connection.execute("INSERT INTO users (name, email, password_hash, role, account_status, is_verified) VALUES (?, ?, ?, 'super_admin', 'active', 1)", (name, email, password_hash))
        message = "Super Admin account created."
    connection.commit()
    connection.close()
    print(message)
    print("Open http://127.0.0.1:5000/admin after starting the server.")


if __name__ == "__main__":
    main()
