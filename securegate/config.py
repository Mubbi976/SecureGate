from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent


def _app_key() -> str:
    configured = os.getenv("SECUREGATE_APP_KEY")
    if configured:
        return configured

    key_path = ROOT / "config" / ".app.key"
    try:
        key = key_path.read_text(encoding="utf-8").strip()
        if key:
            return key
    except FileNotFoundError:
        pass

    key = secrets.token_hex(32)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with key_path.open("x", encoding="utf-8") as key_file:
            key_file.write(key)
    except FileExistsError:
        return key_path.read_text(encoding="utf-8").strip()
    return key


APP_CONFIG: dict[str, Any] = {
    "name": "SecureGate",
    "env": os.getenv("SECUREGATE_ENV", "local"),
    "debug": os.getenv("SECUREGATE_DEBUG", "false").lower() in {"1", "true", "yes"},
    "base_url": os.getenv("SECUREGATE_BASE_URL", ""),
    "timezone": "UTC",
    "app_key": _app_key(),
    "root_path": ROOT,
    "storage_path": ROOT / "storage" / "resources",
}

DB_CONFIG: dict[str, Any] = {
    "host": os.getenv("SECUREGATE_DB_HOST", "127.0.0.1"),
    "port": int(os.getenv("SECUREGATE_DB_PORT", "3306")),
    "database": os.getenv("SECUREGATE_DB_NAME", "securegate"),
    "user": os.getenv("SECUREGATE_DB_USER", "root"),
    "password": os.getenv("SECUREGATE_DB_PASS", ""),
    "charset": "utf8mb4",
}

SECURITY_CONFIG: dict[str, Any] = {
    "session": {
        "name": "SECUREGATE_SID",
        "idle_timeout": 1800,
        "absolute_timeout": 28800,
        "cookie_httponly": True,
        "cookie_samesite": "Strict",
        "enforce_https": False,
    },
    "auth": {
        "password_min_length": 10,
        "max_failed_attempts": 5,
        "lockout_seconds": 300,
        "progressive_delay_base": 1,
        "reset_token_ttl_seconds": 1800,
        "allow_self_registration": False,
    },
    "mfa": {
        "issuer": "SecureGate IAM",
        "totp_period": 30,
        "totp_digits": 6,
        "totp_window": 1,
        "recovery_code_count": 8,
        "require_for_admins": True,
        "require_for_sensitive_resources": True,
        "require_for_privilege_changes": True,
        "require_for_policy_changes": True,
    },
    "classifications": {
        1: "Public",
        2: "Internal",
        3: "Confidential",
        4: "Secret",
        5: "Top Secret",
    },
    "upload": {
        "max_bytes": 5 * 1024 * 1024,
        "allowed_extensions": ["txt", "md", "pdf", "csv", "json"],
    },
}
