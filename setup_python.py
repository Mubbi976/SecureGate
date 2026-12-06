from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

import mysql.connector

from securegate.config import DB_CONFIG
from securegate.database import Database
from securegate.security import Passwords, Totp


ROOT = Path(__file__).resolve().parent
MFA_USERS = {"superadmin", "secadmin", "mgr_ops", "researcher1"}


def apply_sql_file(db: Database, path: Path) -> None:
    content = path.read_text(encoding="utf-8")
    lines: list[str] = []
    for line in content.splitlines():
        if line.lstrip().startswith("--"):
            continue
        lines.append(re.sub(r";\s*--.*$", ";", line))
    statements = re.split(r";\s*(?:\r?\n|$)", "\n".join(lines))
    for statement in statements:
        if statement.strip():
            db.execute(statement)


def initialize_database() -> None:
    database_name = str(DB_CONFIG["database"])
    if not re.fullmatch(r"[A-Za-z0-9_$]+", database_name):
        raise ValueError("Database name may contain only letters, numbers, underscores, and dollar signs.")
    connection_options: dict[str, Any] = dict(DB_CONFIG)
    connection_options.pop("database", None)
    connection = mysql.connector.connect(**connection_options)
    try:
        cursor = connection.cursor()
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{database_name}` "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        connection.commit()
        cursor.close()
    finally:
        connection.close()

    db = Database()
    try:
        existing = db.fetch_all("SHOW TABLES")
        existing_names = {str(next(iter(row.values()))) for row in existing}
        application_tables = existing_names - {"application_sessions"}
        if "users" in application_tables:
            print(f"Database '{database_name}' already contains tables; leaving existing data unchanged.")
            return
        if application_tables:
            raise RuntimeError(
                f"Database '{database_name}' is partially initialized; refusing to seed over existing tables."
            )

        print("Applying database/schema.sql and database/seed.sql...")
        apply_sql_file(db, ROOT / "database" / "schema.sql")
        apply_sql_file(db, ROOT / "database" / "seed.sql")

        password = os.getenv("SECUREGATE_DEMO_PASS", "SecureGate#2026")
        users = db.fetch_all("SELECT id, username, password_hash FROM users ORDER BY id")
        demo_hash = Passwords.hash(password)
        for user in users:
            if user["password_hash"] == "__SETUP_REQUIRED__":
                db.execute(
                    """UPDATE users SET password_hash=%s, password_changed_at=UTC_TIMESTAMP(),
                       status='active', failed_login_attempts=0, locked_until=NULL WHERE id=%s""",
                    (demo_hash, user["id"]),
                )

        totp = Totp()
        for user in users:
            if user["username"] not in MFA_USERS:
                continue
            current = db.fetch_one(
                "SELECT is_enabled FROM mfa_settings WHERE user_id=%s", (user["id"],)
            )
            if current and current["is_enabled"]:
                continue
            secret = totp.generate_secret()
            ciphertext, iv, tag = totp.encrypt_secret(secret)
            db.execute(
                """UPDATE mfa_settings SET is_enabled=1, secret_encrypted=%s, secret_iv=%s,
                   secret_tag=%s, enrolled_at=UTC_TIMESTAMP() WHERE user_id=%s""",
                (ciphertext, iv, tag, user["id"]),
            )
            codes, hashes = totp.generate_recovery_codes(8)
            db.execute("DELETE FROM recovery_codes WHERE user_id=%s", (user["id"],))
            for value in hashes:
                db.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (%s, %s)", (user["id"], value))
            print(f"New MFA enrollment for {user['username']}: {secret}")
            print(f"Recovery codes: {', '.join(codes)}")

        print(f"Demo password for newly initialized accounts: {password}")
        print("Python database setup complete.")
    finally:
        db.close()


if __name__ == "__main__":
    try:
        initialize_database()
    except Exception as error:
        print(f"Database setup failed: {error}", file=sys.stderr)
        raise
