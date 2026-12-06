from __future__ import annotations

import hashlib
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any

from flask import request

from securegate.config import SECURITY_CONFIG
from securegate.database import Database


class SessionManager:
    def __init__(self, db: Database, session_id: str, data: dict[str, Any]) -> None:
        self.db = db
        self.session_id = session_id
        self.data = data
        self.cookie_changed = False

    @property
    def session_hash(self) -> str:
        return hashlib.sha256(self.session_id.encode("ascii")).hexdigest()

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self.data[key] = value

    def remove(self, key: str) -> None:
        self.data.pop(key, None)

    def rotate(self) -> None:
        previous_hash = self.session_hash
        self.session_id = secrets.token_hex(32)
        self.cookie_changed = True
        self.db.execute(
            "UPDATE user_sessions SET session_id_hash = %s WHERE session_id_hash = %s AND revoked_at IS NULL",
            (self.session_hash, previous_hash),
        )
        self.db.execute("DELETE FROM application_sessions WHERE session_id_hash = %s", (previous_hash,))

    def establish_authenticated_session(
        self,
        user_id: int,
        environment: dict[str, Any] | None = None,
        mfa_verified: bool = False,
    ) -> None:
        self.rotate()
        env = environment or {}
        device_trusted = int(bool(env.get("device_trusted", True)))
        network_type = env.get("network_type", "corporate")
        if network_type not in {"corporate", "vpn", "external"}:
            network_type = "corporate"

        now = int(time.time())
        self.data.update(
            {
                "user_id": user_id,
                "auth_stage": "authenticated" if mfa_verified else "mfa_pending",
                "mfa_verified": mfa_verified,
                "device_trusted": bool(device_trusted),
                "network_type": network_type,
                "created_at": now,
                "last_activity": now,
            }
        )
        ttl = int(SECURITY_CONFIG["session"]["absolute_timeout"])
        self.db.execute(
            """INSERT INTO user_sessions
               (session_id_hash, user_id, ip_address, user_agent, device_trusted, network_type,
                mfa_verified, mfa_verified_at, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, NULL, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s SECOND))""",
            (
                self.session_hash,
                user_id,
                request.remote_addr or "127.0.0.1",
                request.user_agent.string[:500],
                device_trusted,
                network_type,
                int(mfa_verified),
                ttl,
            ),
        )

    def mark_mfa_verified(self) -> None:
        self.set("auth_stage", "authenticated")
        self.set("mfa_verified", True)
        self.db.execute(
            """UPDATE user_sessions SET mfa_verified = 1, mfa_verified_at = UTC_TIMESTAMP()
               WHERE session_id_hash = %s AND revoked_at IS NULL""",
            (self.session_hash,),
        )

    def update_environment(self, device_trusted: bool, network_type: str) -> None:
        if network_type not in {"corporate", "vpn", "external"}:
            network_type = "corporate"
        self.set("device_trusted", device_trusted)
        self.set("network_type", network_type)
        self.db.execute(
            """UPDATE user_sessions SET device_trusted = %s, network_type = %s
               WHERE session_id_hash = %s AND revoked_at IS NULL""",
            (int(device_trusted), network_type, self.session_hash),
        )

    def is_authenticated(self) -> bool:
        return int(self.get("user_id", 0) or 0) > 0 and self.get("auth_stage") == "authenticated"

    def is_mfa_pending(self) -> bool:
        return int(self.get("user_id", 0) or 0) > 0 and self.get("auth_stage") in {
            "mfa_pending",
            "mfa_enroll_required",
        }

    def user_id(self) -> int | None:
        try:
            user_id = int(self.get("user_id", 0))
        except (TypeError, ValueError):
            return None
        return user_id if user_id > 0 else None

    def environment(self) -> dict[str, Any]:
        now = time.gmtime()
        return {
            "device_trusted": bool(self.get("device_trusted", True)),
            "network_type": str(self.get("network_type", "corporate")),
            "mfa_verified": bool(self.get("mfa_verified", False)),
            "access_hour": now.tm_hour,
            "ip_address": request.remote_addr or "127.0.0.1",
            "authenticated": self.is_authenticated(),
        }

    def revoke_user_sessions(self, user_id: int, except_hash: str | None = None) -> None:
        if except_hash is None:
            self.db.execute(
                "UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE user_id = %s AND revoked_at IS NULL",
                (user_id,),
            )
        else:
            self.db.execute(
                """UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP()
                   WHERE user_id = %s AND session_id_hash <> %s AND revoked_at IS NULL""",
                (user_id, except_hash),
            )

    def destroy(self) -> None:
        self.db.execute(
            "UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE session_id_hash = %s AND revoked_at IS NULL",
            (self.session_hash,),
        )
        self.db.execute("DELETE FROM application_sessions WHERE session_id_hash = %s", (self.session_hash,))
        self.data.clear()
        self.rotate()

    def enforce_validity(self) -> None:
        user_id = self.user_id()
        if user_id is None:
            return
        now = int(time.time())
        idle = int(SECURITY_CONFIG["session"]["idle_timeout"])
        absolute = int(SECURITY_CONFIG["session"]["absolute_timeout"])
        if now - int(self.get("last_activity", now)) > idle or now - int(self.get("created_at", now)) > absolute:
            self.destroy()
            return

        row = self.db.fetch_one(
            """SELECT id, revoked_at, expires_at FROM user_sessions
               WHERE session_id_hash = %s""",
            (self.session_hash,),
        )
        expiry = row["expires_at"] if row is not None else None
        expired = expiry is not None and expiry.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
        if row is None or row["revoked_at"] is not None or expired:
            self.destroy()
            return

        self.data["last_activity"] = now
        self.db.execute(
            "UPDATE user_sessions SET last_activity_at = UTC_TIMESTAMP() WHERE id = %s",
            (row["id"],),
        )


def load_session(db: Database, cookie_value: str | None) -> SessionManager:
    session_id = cookie_value if cookie_value and len(cookie_value) == 64 else secrets.token_hex(32)
    if not all(char in "0123456789abcdef" for char in session_id):
        session_id = secrets.token_hex(32)

    digest = hashlib.sha256(session_id.encode("ascii")).hexdigest()
    row = db.fetch_one(
        """SELECT payload FROM application_sessions
           WHERE session_id_hash = %s AND expires_at > UTC_TIMESTAMP()""",
        (digest,),
    )
    if row is None:
        session_id = secrets.token_hex(32)
        data: dict[str, Any] = {}
    else:
        try:
            decoded = json.loads(row["payload"])
            data = decoded if isinstance(decoded, dict) else {}
        except (TypeError, json.JSONDecodeError):
            data = {}

    manager = SessionManager(db, session_id, data)
    manager.cookie_changed = row is None
    manager.enforce_validity()
    return manager


def save_session(session: SessionManager) -> None:
    payload = json.dumps(session.data, separators=(",", ":"), ensure_ascii=True)
    session.db.execute(
        """INSERT INTO application_sessions (session_id_hash, payload, expires_at)
           VALUES (%s, %s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 10 HOUR))
           ON DUPLICATE KEY UPDATE payload = VALUES(payload), expires_at = VALUES(expires_at)""",
        (session.session_hash, payload),
    )
