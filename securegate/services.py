from __future__ import annotations

import hashlib
import re
import secrets
import time
import uuid
from pathlib import Path
from typing import Any

from flask import request

from securegate.config import APP_CONFIG, SECURITY_CONFIG
from securegate.database import Database
from securegate.security import (
    AuthenticationError,
    AuthorizationError,
    Passwords,
    Totp,
    ValidationError,
    Validator,
)
from securegate.sessions import SessionManager


class AuditLogger:
    def __init__(self, db: Database) -> None:
        self.db = db

    def log(
        self,
        event_type: str,
        category: str,
        action: str,
        decision: str = "INFO",
        user_id: int | None = None,
        username: str | None = None,
        resource_id: int | None = None,
        reason: str | None = None,
        policy_summary: str | None = None,
        severity: str = "low",
    ) -> None:
        if username is None and user_id is not None:
            row = self.db.fetch_one("SELECT username FROM users WHERE id = %s", (user_id,))
            username = row["username"] if row else None
        self.db.execute(
            """INSERT INTO audit_logs
               (user_id, username, event_type, category, action, resource_id, decision,
                reason, policy_summary, ip_address, user_agent, severity)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                user_id,
                username,
                event_type[:80],
                category,
                action[:80],
                resource_id,
                decision,
                reason[:255] if reason else None,
                policy_summary,
                request.remote_addr or "127.0.0.1",
                request.user_agent.string[:500],
                severity,
            ),
        )
        if decision == "DENIED" and category == "authz" and user_id is not None:
            recent = self.db.fetch_one(
                """SELECT COUNT(*) AS cnt FROM audit_logs WHERE user_id = %s
                   AND category = 'authz' AND decision = 'DENIED'
                   AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 5 MINUTE)""",
                (user_id,),
            )
            if int((recent or {}).get("cnt", 0)) >= 3:
                self.create_alert_once(
                    user_id,
                    "repeated_access_denials",
                    "high",
                    "Repeated Unauthorized Access Attempts",
                    f"User '{username}' triggered multiple authorization denials within 5 minutes.",
                )

    def create_alert(
        self,
        user_id: int | None,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        source_ip: str | None = None,
    ) -> None:
        if severity not in {"medium", "high", "critical"}:
            severity = "high"
        self.db.execute(
            """INSERT INTO security_alerts (user_id, alert_type, severity, title, description, source_ip)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (user_id, alert_type[:80], severity, title[:160], description, source_ip or request.remote_addr),
        )

    def create_alert_once(
        self,
        user_id: int | None,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        source_ip: str | None = None,
    ) -> None:
        row = self.db.fetch_one(
            """SELECT id FROM security_alerts WHERE alert_type = %s
               AND COALESCE(user_id, 0) = COALESCE(%s, 0) AND is_resolved = 0
               AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)""",
            (alert_type, user_id),
        )
        if row is None:
            self.create_alert(user_id, alert_type, severity, title, description, source_ip)


class RbacService:
    def __init__(self, db: Database, audit: AuditLogger) -> None:
        self.db = db
        self.audit = audit

    def get_user_roles(self, user_id: int) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """SELECT r.* FROM roles r JOIN user_roles ur ON ur.role_id = r.id
               WHERE ur.user_id = %s ORDER BY r.hierarchy_level DESC""",
            (user_id,),
        )

    def get_max_hierarchy(self, user_id: int) -> int:
        row = self.db.fetch_one(
            """SELECT COALESCE(MAX(r.hierarchy_level), 0) AS max_lvl
               FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = %s""",
            (user_id,),
        )
        return int((row or {}).get("max_lvl", 0))

    def is_super_admin(self, user_id: int) -> bool:
        return self.db.fetch_one(
            """SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
               WHERE ur.user_id = %s AND r.slug = 'super_admin' LIMIT 1""",
            (user_id,),
        ) is not None

    def get_effective_permissions(self, user_id: int) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """SELECT DISTINCT p.id, p.name, p.slug, p.module, p.description
               FROM permissions p JOIN role_permissions rp ON rp.permission_id = p.id
               JOIN user_roles ur ON ur.role_id = rp.role_id WHERE ur.user_id = %s
               ORDER BY p.module, p.slug""",
            (user_id,),
        )

    def permission_slugs(self, user_id: int) -> list[str]:
        return [str(row["slug"]) for row in self.get_effective_permissions(user_id)]

    def evaluate(self, user_id: int, permission: str) -> dict[str, Any]:
        roles = self.get_user_roles(user_id)
        if not roles:
            return {"allowed": False, "roles": [], "reason": "RBAC: No roles assigned to user."}
        allowed = permission in self.permission_slugs(user_id)
        role_names = [str(role["name"]) for role in roles]
        reason = (
            f"RBAC: Permission '{permission}' granted via role(s): {', '.join(role_names)}"
            if allowed
            else f"RBAC: Role(s) [{', '.join(role_names)}] lack required permission '{permission}'."
        )
        return {"allowed": allowed, "roles": role_names, "reason": reason}

    def list_roles(self) -> list[dict[str, Any]]:
        roles = self.db.fetch_all("SELECT * FROM roles ORDER BY hierarchy_level DESC")
        for role in roles:
            role["permissions"] = self.db.fetch_all(
                """SELECT p.* FROM permissions p JOIN role_permissions rp ON rp.permission_id = p.id
                   WHERE rp.role_id = %s ORDER BY p.module, p.slug""",
                (role["id"],),
            )
        return roles

    def list_permissions(self) -> list[dict[str, Any]]:
        return self.db.fetch_all("SELECT * FROM permissions ORDER BY module, slug")

    def assign_role(self, target_user_id: int, role_id: int, actor_id: int) -> None:
        role = self.db.fetch_one("SELECT * FROM roles WHERE id = %s", (role_id,))
        if role is None:
            raise ValidationError("Role does not exist.")
        if not self.is_super_admin(actor_id) and int(role["hierarchy_level"]) >= self.get_max_hierarchy(actor_id):
            self.audit.log(
                "privilege_escalation_blocked", "admin", "assign_role", "DENIED", actor_id,
                reason=f"Blocked assigning role '{role['slug']}' to user {target_user_id}.", severity="critical",
            )
            self.audit.create_alert(
                actor_id, "privilege_escalation_attempt", "critical", "Blocked Privilege Escalation Attempt",
                f"Actor ID {actor_id} attempted to assign higher-privilege role '{role['name']}'.",
            )
            raise AuthorizationError("Privilege escalation blocked: you cannot assign a role at or above your own level.")
        self.db.execute(
            "INSERT IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (%s, %s, %s)",
            (target_user_id, role_id, actor_id),
        )
        self.audit.log("privilege_change_role_assigned", "admin", "assign_role", "GRANTED", actor_id,
                       reason=f"Assigned role '{role['name']}' to user ID {target_user_id}.", severity="medium")

    def remove_role(self, target_user_id: int, role_id: int, actor_id: int) -> None:
        role = self.db.fetch_one("SELECT * FROM roles WHERE id = %s", (role_id,))
        if role is None:
            raise ValidationError("Role not found.")
        if target_user_id == actor_id and role["slug"] == "super_admin":
            raise AuthorizationError("Cannot remove your own Super Administrator role to prevent administrative lockout.")
        if not self.is_super_admin(actor_id) and int(role["hierarchy_level"]) >= self.get_max_hierarchy(actor_id):
            raise AuthorizationError("Cannot revoke a role at or above your own privilege level.")
        self.db.execute("DELETE FROM user_roles WHERE user_id = %s AND role_id = %s", (target_user_id, role_id))
        self.audit.log("privilege_change_role_revoked", "admin", "revoke_role", "GRANTED", actor_id,
                       reason=f"Revoked role '{role['name']}' from user ID {target_user_id}.", severity="medium")

    def create_role(self, name: str, slug: str, description: str, level: int, actor_id: int) -> int:
        name = Validator.sanitize_text(name, 60)
        slug = re.sub(r"[^a-zA-Z0-9_]", "_", slug.strip().lower())
        description = Validator.sanitize_text(description, 255)
        level = Validator.int_range(level, 1, 99, "hierarchy level")
        if not name or not slug:
            raise ValidationError("Role name and slug are required.")
        actor_level = self.get_max_hierarchy(actor_id)
        if not self.is_super_admin(actor_id) and level >= actor_level:
            raise AuthorizationError("Privilege escalation blocked: cannot create a role equal or higher than your own authority.")
        role_id = self.db.insert(
            "INSERT INTO roles (name, slug, description, hierarchy_level, is_system) VALUES (%s, %s, %s, %s, 0)",
            (name, slug, description, level),
        )
        self.audit.log("role_created", "admin", "create_role", "GRANTED", actor_id,
                       reason=f"Created role '{name}' ({slug}, hierarchy {level}).", severity="medium")
        return role_id

    def set_role_permissions(self, role_id: int, permission_ids: list[str], actor_id: int) -> None:
        role = self.db.fetch_one("SELECT * FROM roles WHERE id = %s", (role_id,))
        if role is None:
            raise ValidationError("Role not found.")
        if not self.is_super_admin(actor_id) and int(role["hierarchy_level"]) >= self.get_max_hierarchy(actor_id):
            raise AuthorizationError("Cannot modify permissions of a role at or above your own hierarchy level.")
        self.db.begin()
        try:
            self.db.execute("DELETE FROM role_permissions WHERE role_id = %s", (role_id,))
            for value in permission_ids:
                permission_id = int(value)
                if permission_id > 0:
                    self.db.execute(
                        "INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES (%s, %s)",
                        (role_id, permission_id),
                    )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.audit.log("role_permissions_updated", "admin", "update_role_permissions", "GRANTED", actor_id,
                       reason=f"Updated permissions for role '{role['name']}'.", severity="medium")


class AbacService:
    def __init__(self, db: Database, audit: AuditLogger) -> None:
        self.db = db
        self.audit = audit

    def list_policies(self) -> list[dict[str, Any]]:
        policies = self.db.fetch_all("SELECT * FROM access_policies ORDER BY priority, id")
        for policy in policies:
            policy["conditions"] = self.db.fetch_all(
                "SELECT * FROM policy_conditions WHERE policy_id = %s ORDER BY id", (policy["id"],)
            )
        return policies

    @staticmethod
    def _compare(actual: Any, operator: str, expected: str) -> bool:
        if actual is None:
            return False
        actual_text = ("1" if actual else "0") if isinstance(actual, bool) else str(actual).strip().lower()
        expected_text = expected.strip().lower()
        if operator == "eq":
            return actual_text == expected_text
        if operator == "neq":
            return actual_text != expected_text
        if operator in {"gt", "gte", "lt", "lte"}:
            try:
                left, right = float(actual), float(expected)
            except (TypeError, ValueError):
                return False
            return {"gt": left > right, "gte": left >= right, "lt": left < right, "lte": left <= right}[operator]
        if operator in {"in", "not_in"}:
            matched = actual_text in [part.strip() for part in expected_text.split(",")]
            return matched if operator == "in" else not matched
        if operator == "contains":
            return expected_text in actual_text
        return False

    def evaluate(
        self,
        subject: dict[str, Any],
        resource: dict[str, Any] | None,
        action: str,
        environment: dict[str, Any],
    ) -> dict[str, Any]:
        matched_allow = None
        summaries: list[str] = []
        action = action.lower()
        for policy in self.list_policies():
            if not policy["is_active"]:
                continue
            scope = (policy["action_scope"] or "*").strip().lower()
            if scope not in {"", "*"} and action not in [item.strip() for item in scope.split(",")]:
                continue
            conditions = policy["conditions"]
            if resource is None and any(row["category"] == "resource" for row in conditions):
                continue
            all_match = True
            for condition in conditions:
                category = condition["category"]
                attr = condition["attribute_name"]
                if category == "subject":
                    actual = subject.get(attr)
                elif category == "resource":
                    actual = (resource or {}).get(attr, (resource or {}).get("custom_attributes", {}).get(attr))
                elif category == "action":
                    actual = action if attr in {"name", "action"} else None
                elif category == "environment":
                    actual = environment.get(attr)
                else:
                    actual = None
                if not self._compare(actual, condition["operator"], condition["attribute_value"]):
                    all_match = False
                    break
            summaries.append(f"{policy['name']} [{policy['effect']}]: {'MATCHED' if all_match else 'NOT_MATCHED'}")
            if all_match and policy["effect"] == "DENY":
                return {
                    "allowed": False, "explicit_deny": True, "require_mfa": False,
                    "matched_policy": policy, "summary": summaries,
                    "reason": f"ABAC Explicit DENY policy triggered: '{policy['name']}' ({policy['description']}).",
                }
            if all_match and policy["effect"] == "ALLOW" and matched_allow is None:
                matched_allow = policy

        if matched_allow:
            return {
                "allowed": True, "explicit_deny": False,
                "require_mfa": bool(matched_allow["require_mfa"]), "matched_policy": matched_allow,
                "summary": summaries, "reason": f"ABAC ALLOW policy matched: '{matched_allow['name']}'.",
            }
        return {
            "allowed": False, "explicit_deny": False, "require_mfa": False, "matched_policy": None,
            "summary": summaries,
            "reason": "ABAC: No active ALLOW policy matched current subject/resource/environment attributes (deny-by-default).",
        }

    def create_policy(self, data: dict[str, Any], conditions: list[dict[str, str]], actor_id: int) -> int:
        name = Validator.sanitize_text(data.get("name"), 120)
        description = Validator.sanitize_text(data.get("description"), 255)
        effect = Validator.enum(data.get("effect", "ALLOW"), ["ALLOW", "DENY"], "effect")
        priority = Validator.int_range(data.get("priority", 100), 1, 9999, "priority")
        scope = Validator.sanitize_text(data.get("action_scope", "*"), 80) or "*"
        if not name or not conditions:
            raise ValidationError("Policy name and at least one condition are required.")
        self.db.begin()
        try:
            policy_id = self.db.insert(
                """INSERT INTO access_policies
                   (name, description, effect, priority, action_scope, require_mfa, is_active, created_by)
                   VALUES (%s, %s, %s, %s, %s, %s, 1, %s)""",
                (name, description, effect, priority, scope, int(bool(data.get("require_mfa"))), actor_id),
            )
            for condition in conditions:
                category = Validator.enum(condition.get("category", ""), ["subject", "resource", "action", "environment"], "category")
                operator = Validator.enum(condition.get("operator", "eq"), ["eq", "neq", "gte", "lte", "gt", "lt", "in", "not_in", "contains"], "operator")
                attr = Validator.sanitize_text(condition.get("attribute_name"), 60)
                value = Validator.sanitize_text(condition.get("attribute_value"), 255)
                if not attr or not value:
                    raise ValidationError("Each policy condition requires an attribute name and value.")
                self.db.execute(
                    """INSERT INTO policy_conditions
                       (policy_id, category, attribute_name, operator, attribute_value)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (policy_id, category, attr, operator, value),
                )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.audit.log("abac_policy_created", "policy", "create_policy", "GRANTED", actor_id,
                       reason=f"Created ABAC {effect} policy '{name}'.", severity="medium")
        return policy_id

    def toggle_policy(self, policy_id: int, active: bool, actor_id: int) -> None:
        self.db.execute("UPDATE access_policies SET is_active = %s WHERE id = %s", (int(active), policy_id))
        self.audit.log("abac_policy_toggled", "policy", "toggle_policy", "GRANTED", actor_id,
                       reason=f"{'Enabled' if active else 'Disabled'} ABAC policy ID {policy_id}.", severity="medium")

    def delete_policy(self, policy_id: int, actor_id: int) -> None:
        self.db.execute("DELETE FROM access_policies WHERE id = %s", (policy_id,))
        self.audit.log("abac_policy_deleted", "policy", "delete_policy", "GRANTED", actor_id,
                       reason=f"Deleted ABAC policy ID {policy_id}.", severity="high")


class DacService:
    ACTION_COLUMNS = {
        "read": "can_read", "write": "can_write", "update": "can_update",
        "delete": "can_delete", "download": "can_download", "share": "can_share",
    }

    def __init__(self, db: Database, audit: AuditLogger) -> None:
        self.db = db
        self.audit = audit

    def evaluate(self, user_id: int, resource: dict[str, Any], action: str) -> dict[str, Any]:
        if int(resource.get("owner_id", 0)) == user_id:
            return {"allowed": True, "via": "owner", "reason": "DAC: User is the resource owner."}
        column = self.ACTION_COLUMNS.get(action.lower())
        if column is None:
            return {"allowed": False, "via": "none", "reason": f"DAC: Unsupported resource action '{action}'."}
        grant = self.db.fetch_one(
            f"""SELECT {column} AS granted FROM resource_permissions
                WHERE resource_id = %s AND user_id = %s
                  AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1""",
            (resource["id"], user_id),
        )
        if grant and int(grant["granted"]) == 1:
            return {"allowed": True, "via": "dac_grant", "reason": f"DAC: Explicit discretionary '{action}' grant exists for user."}
        return {"allowed": False, "via": "none", "reason": f"DAC: User is not the owner and has no discretionary '{action}' permission on this resource."}

    def can_manage_shares(self, user_id: int, resource: dict[str, Any], super_admin: bool = False) -> bool:
        if int(resource["owner_id"]) == user_id or super_admin:
            return True
        return self.db.fetch_one(
            """SELECT can_share FROM resource_permissions WHERE resource_id = %s AND user_id = %s
               AND can_share = 1 AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP())""",
            (resource["id"], user_id),
        ) is not None

    def grant(
        self, resource_id: int, target_id: int, permissions: dict[str, Any], actor_id: int,
        super_admin: bool = False, expires_at: str | None = None,
    ) -> None:
        resource = self.db.fetch_one("SELECT * FROM resources WHERE id = %s", (resource_id,))
        if resource is None:
            raise ValidationError("Resource not found.")
        if not self.can_manage_shares(actor_id, resource, super_admin):
            self.audit.log("dac_share_denied", "resource", "share", "DENIED", actor_id, resource_id=resource_id,
                           reason="Only the resource owner or authorized sharer can grant DAC permissions.", severity="high")
            raise AuthorizationError("Only the resource owner or authorized sharer can modify DAC permissions.")
        if target_id == int(resource["owner_id"]):
            raise ValidationError("The resource owner already holds full discretionary ownership.")
        target = self.db.fetch_one("SELECT username FROM users WHERE id = %s", (target_id,))
        if target is None:
            raise ValidationError("Target user not found.")
        flags = [int(bool(permissions.get(column))) for column in (
            "can_read", "can_write", "can_update", "can_delete", "can_download", "can_share"
        )]
        self.db.execute(
            """INSERT INTO resource_permissions
               (resource_id, user_id, can_read, can_write, can_update, can_delete, can_download, can_share, granted_by, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON DUPLICATE KEY UPDATE can_read=VALUES(can_read), can_write=VALUES(can_write),
               can_update=VALUES(can_update), can_delete=VALUES(can_delete),
               can_download=VALUES(can_download), can_share=VALUES(can_share),
               granted_by=VALUES(granted_by), expires_at=VALUES(expires_at)""",
            (resource_id, target_id, *flags, actor_id, expires_at),
        )
        self.audit.log("dac_permission_granted", "resource", "share", "GRANTED", actor_id,
                       resource_id=resource_id, reason=f"Granted DAC permissions to '{target['username']}'.")

    def revoke(self, resource_id: int, target_id: int, actor_id: int, super_admin: bool = False) -> None:
        resource = self.db.fetch_one("SELECT * FROM resources WHERE id = %s", (resource_id,))
        if resource is None:
            raise ValidationError("Resource not found.")
        if not self.can_manage_shares(actor_id, resource, super_admin):
            raise AuthorizationError("Not authorized to revoke DAC permissions on this resource.")
        self.db.execute("DELETE FROM resource_permissions WHERE resource_id = %s AND user_id = %s", (resource_id, target_id))
        self.audit.log("dac_permission_revoked", "resource", "revoke_share", "GRANTED", actor_id,
                       resource_id=resource_id, reason=f"Revoked DAC permissions for user ID {target_id}.")

    def acl(self, resource_id: int) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """SELECT rp.*, u.username, u.full_name, ua.clearance_label, ua.clearance_level
               FROM resource_permissions rp JOIN users u ON u.id = rp.user_id
               LEFT JOIN user_attributes ua ON ua.user_id = u.id
               WHERE rp.resource_id = %s ORDER BY u.username""",
            (resource_id,),
        )


class MacService:
    LEVELS = {int(key): str(value) for key, value in SECURITY_CONFIG["classifications"].items()}

    def __init__(self, db: Database, audit: AuditLogger) -> None:
        self.db = db
        self.audit = audit

    def label(self, level: int) -> str:
        return self.LEVELS.get(level, "Unknown")

    def evaluate(self, clearance: int, classification: int, action: str, allow_write_down: bool = False) -> dict[str, Any]:
        user_label, resource_label = self.label(clearance), self.label(classification)
        if clearance < classification:
            return {
                "allowed": False, "rule": "no_read_up",
                "reason": f"MAC Denied (No Read Up): User clearance '{user_label}' (L{clearance}) is insufficient for '{resource_label}' (L{classification}) resource.",
            }
        if action.lower() in {"write", "update", "delete"} and clearance > classification:
            if not allow_write_down:
                return {
                    "allowed": False, "rule": "no_write_down",
                    "reason": f"MAC Denied (No Write Down): Subject with '{user_label}' (L{clearance}) clearance cannot {action} a lower '{resource_label}' (L{classification}) resource without an explicit declassification policy.",
                }
            return {
                "allowed": True, "rule": "explicit_write_down_policy",
                "reason": f"MAC Permitted via Explicit Policy: Authorized write-down from '{user_label}' (L{clearance}) to '{resource_label}' (L{classification}).",
            }
        return {
            "allowed": True, "rule": "clearance_satisfied",
            "reason": f"MAC Permitted: User clearance '{user_label}' (L{clearance}) satisfies '{resource_label}' (L{classification}) for '{action}'.",
        }

    def set_classification(self, resource_id: int, level: int, actor_id: int, allowed: bool) -> None:
        if not allowed:
            self.audit.log("mac_classification_tamper_blocked", "admin", "set_classification", "DENIED",
                           actor_id, resource_id=resource_id,
                           reason="Resource owner or unauthorized user attempted to alter mandatory classification.",
                           severity="critical")
            raise AuthorizationError("MAC Protection: Only authorized administrators can modify mandatory resource classifications.")
        if level not in self.LEVELS:
            raise ValidationError("Invalid classification level.")
        self.db.execute(
            "UPDATE resources SET classification_level = %s, classification_label = %s WHERE id = %s",
            (level, self.label(level), resource_id),
        )
        self.audit.log("mac_classification_updated", "admin", "set_classification", "GRANTED", actor_id,
                       resource_id=resource_id, reason=f"Updated mandatory classification to '{self.label(level)}' (Level {level}).",
                       severity="medium")

    def set_user_clearance(self, user_id: int, level: int, actor_id: int, allowed: bool) -> None:
        if not allowed:
            raise AuthorizationError("Insufficient privileges to update user security clearance.")
        if level not in self.LEVELS:
            raise ValidationError("Invalid clearance level.")
        self.db.execute(
            "UPDATE user_attributes SET clearance_level = %s, clearance_label = %s WHERE user_id = %s",
            (level, self.label(level), user_id),
        )
        self.audit.log("privilege_change_clearance_updated", "admin", "set_clearance", "GRANTED", actor_id,
                       reason=f"Updated user ID {user_id} clearance to '{self.label(level)}' (Level {level}).",
                       severity="high")


class AuthorizationEngine:
    ACTION_PERMISSIONS = {
        "read": "resource.read", "create": "resource.create", "write": "resource.update",
        "update": "resource.update", "delete": "resource.delete", "download": "resource.download",
        "share": "resource.share", "user.view": "user.view", "user.manage": "user.manage",
        "role.manage": "role.manage", "policy.view": "policy.view", "policy.manage": "policy.manage",
        "classification.manage": "classification.manage", "audit.view": "audit.view",
        "alert.manage": "alert.manage", "system.settings": "system.settings", "test.run": "test.run",
    }
    MFA_SENSITIVE = {"user.manage", "role.manage", "policy.manage", "classification.manage", "system.settings"}

    def __init__(
        self, db: Database, session: SessionManager, rbac: RbacService, abac: AbacService,
        dac: DacService, mac: MacService, audit: AuditLogger,
    ) -> None:
        self.db, self.session, self.rbac, self.abac = db, session, rbac, abac
        self.dac, self.mac, self.audit = dac, mac, audit

    def evaluate(
        self,
        user_id: int | None,
        action: str,
        resource: dict[str, Any] | None = None,
        override_env: dict[str, Any] | None = None,
        log_decision: bool = True,
    ) -> dict[str, Any]:
        action = action.strip().lower()
        env = self.session.environment()
        if override_env:
            env.update(override_env)
        user = self.db.fetch_one("SELECT * FROM users WHERE id = %s", (user_id,)) if user_id else None
        authenticated = bool(user and env.get("authenticated") and user["status"] == "active")
        checks: list[dict[str, Any]] = []
        reasons: list[str] = []

        def add(step: int, name: str, passed: bool | None, detail: str) -> None:
            checks.append({"step": step, "name": name, "status": "N/A" if passed is None else ("PASS" if passed else "FAIL"), "detail": detail})

        add(1, "Authentication", authenticated, f"Authenticated active user '{user['username']}'." if authenticated else "User is not authenticated or account is not active.")
        if not authenticated:
            reasons.append("Authentication required: session is unauthenticated or account inactive.")

        subject = self.db.fetch_one("SELECT * FROM user_attributes WHERE user_id = %s", (user_id,)) or {} if user_id else {}
        mfa = self.db.fetch_one("SELECT * FROM mfa_settings WHERE user_id = %s", (user_id,)) or {} if user_id else {}
        mfa_reason = self._mfa_requirement(user_id, action, resource, mfa)
        mfa_passed = mfa_reason is None or bool(env.get("mfa_verified"))
        add(2, "MFA Verification", mfa_passed,
            "MFA not mandatory for this action." if mfa_reason is None else (
                "MFA verified for current session." if mfa_passed else f"MFA verification required ({mfa_reason})."
            ))
        if not mfa_passed:
            reasons.append(f"MFA verification required: {mfa_reason}.")

        permission = self.ACTION_PERMISSIONS.get(action, action)
        rbac = self.rbac.evaluate(user_id, permission) if user_id else {
            "allowed": False, "reason": "RBAC: No subject identity."
        }
        add(3, "RBAC (Role Permissions)", bool(rbac["allowed"]), rbac["reason"])
        if not rbac["allowed"]:
            reasons.append(rbac["reason"])

        resource_attrs = dict(resource) if resource else None
        if resource is not None and resource.get("id") is not None:
            custom = self.db.fetch_all(
                "SELECT attr_key, attr_value FROM resource_attributes WHERE resource_id = %s",
                (resource["id"],),
            )
            resource_attrs["custom_attributes"] = {row["attr_key"]: row["attr_value"] for row in custom}
        abac = self.abac.evaluate(subject, resource_attrs, action, env)
        abac_passed = bool(abac["allowed"]) and not bool(abac["explicit_deny"])
        if abac["allowed"] and abac["require_mfa"] and not env.get("mfa_verified"):
            abac_passed = False
            policy_name = abac["matched_policy"]["name"]
            reasons.append(f"ABAC policy '{policy_name}' mandates MFA verification.")
        add(4, "ABAC (Attribute Policy)", abac_passed, abac["reason"])
        if not abac_passed and not abac["explicit_deny"]:
            reasons.append(abac["reason"])

        resource_actions = {"read", "write", "update", "delete", "download", "share"}
        if resource is not None and action in resource_actions and resource.get("id") is not None:
            dac = self.dac.evaluate(user_id, resource, action) if user_id else {
                "allowed": False, "reason": "DAC: No user identity."
            }
            add(5, "DAC (Ownership & ACL)", bool(dac["allowed"]), dac["reason"])
            if not dac["allowed"]:
                reasons.append(dac["reason"])
        else:
            add(5, "DAC (Ownership & ACL)", None,
                "Creating a new resource assigns initial ownership to creator." if action == "create" else "Non-resource administrative action.")

        if resource is not None and resource.get("classification_level") is not None:
            clearance = int(subject.get("clearance_level", 1))
            level = int(resource["classification_level"])
            perms = self.rbac.permission_slugs(user_id) if user_id else []
            write_down = bool(user_id and (self.rbac.is_super_admin(user_id) or "classification.manage" in perms))
            mac = self.mac.evaluate(clearance, level, action, write_down)
            add(6, "MAC (Clearance Hierarchy)", bool(mac["allowed"]), mac["reason"])
            if not mac["allowed"]:
                reasons.append(mac["reason"])
        else:
            add(6, "MAC (Clearance Hierarchy)", None, "No mandatory resource classification involved.")

        explicit_deny = bool(abac["explicit_deny"]) or bool(resource and resource.get("is_locked"))
        if abac["explicit_deny"]:
            deny_detail = abac["reason"]
            reasons.append(deny_detail)
        elif resource and resource.get("is_locked"):
            deny_detail = "Resource is administratively locked against access."
            reasons.append(deny_detail)
        else:
            deny_detail = "No explicit deny rules triggered."
        add(7, "Explicit Deny Rules", not explicit_deny, deny_detail)

        employment = str(subject.get("employment_status", "full_time"))
        context_valid = authenticated and employment != "terminated"
        context_detail = (
            f"Security context valid (network={env.get('network_type')}, trusted={'yes' if env.get('device_trusted') else 'no'}, employment={employment})."
            if context_valid else "Invalid security context (unauthenticated or terminated employment status)."
        )
        add(8, "Security Context Validation", context_valid, context_detail)
        if not context_valid:
            reasons.append(context_detail)

        allowed = all(row["status"] != "FAIL" for row in checks)
        decision = "GRANTED" if allowed else "DENIED"
        reason = "All mandatory security layers satisfied." if allowed else (reasons[0] if reasons else "Access denied by default security policy.")
        if log_decision:
            summary = " | ".join(f"L{row['step']} {row['name']}: {row['status']}" for row in checks)
            self.audit.log(
                "access_granted" if allowed else "access_denied", "authz", action, decision, user_id,
                user["username"] if user else None, resource.get("id") if resource else None,
                reason, summary, "low" if allowed else "medium",
            )
        return {
            "decision": decision, "allowed": allowed, "reason": reason,
            "all_reasons": list(dict.fromkeys(reasons)), "policy_summary": checks,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "user_id": user_id,
            "resource_id": resource.get("id") if resource else None, "action": action,
        }

    def authorize(self, user_id: int | None, action: str, resource: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self.evaluate(user_id, action, resource)
        if not result["allowed"]:
            raise AuthorizationError(result["reason"])
        return result

    def _mfa_requirement(
        self, user_id: int | None, action: str, resource: dict[str, Any] | None, mfa: dict[str, Any]
    ) -> str | None:
        if user_id is None:
            return "unauthenticated session"
        if mfa.get("is_enabled") or mfa.get("is_required"):
            return "account MFA policy"
        if action in self.MFA_SENSITIVE:
            return "sensitive administrative action"
        if self.setting("require_mfa_for_admins", "1") == "1":
            if any(role["slug"] in {"super_admin", "security_admin"} for role in self.rbac.get_user_roles(user_id)):
                return "administrator MFA policy"
        if (
            self.setting("require_mfa_for_sensitive", "1") == "1"
            and resource is not None and int(resource.get("classification_level", 1)) >= 3
        ):
            return "Confidential+ resource classification requires MFA"
        return None

    def setting(self, key: str, default: str) -> str:
        row = self.db.fetch_one("SELECT setting_value FROM system_settings WHERE setting_key = %s", (key,))
        return str(row["setting_value"]) if row else default


class ResourceService:
    def __init__(self, db: Database, authz: AuthorizationEngine, mac: MacService, audit: AuditLogger) -> None:
        self.db, self.authz, self.mac, self.audit = db, authz, mac, audit
        self.storage = Path(APP_CONFIG["storage_path"])

    def list_all(self) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """SELECT r.*, u.username AS owner_username, u.full_name AS owner_name
               FROM resources r JOIN users u ON u.id = r.owner_id
               ORDER BY r.classification_level DESC, r.created_at DESC"""
        )

    def find(self, resource_id: int) -> dict[str, Any] | None:
        return self.db.fetch_one(
            """SELECT r.*, u.username AS owner_username, u.full_name AS owner_name
               FROM resources r JOIN users u ON u.id = r.owner_id WHERE r.id = %s""",
            (resource_id,),
        )

    def find_uuid(self, resource_uuid: str) -> dict[str, Any] | None:
        return self.db.fetch_one(
            """SELECT r.*, u.username AS owner_username, u.full_name AS owner_name
               FROM resources r JOIN users u ON u.id = r.owner_id WHERE r.uuid = %s""",
            (resource_uuid,),
        )

    def create(self, actor_id: int, data: dict[str, Any], upload: Any = None) -> int:
        title = Validator.sanitize_text(data.get("title"), 160)
        description = Validator.sanitize_text(data.get("description"), 1000)
        resource_type = Validator.enum(data.get("resource_type", "document"), ["document", "report", "dataset", "config", "file"], "resource type")
        department = Validator.sanitize_text(data.get("department", "General"), 60)
        level = Validator.int_range(data.get("classification_level", 2), 1, 5, "classification level")
        sensitivity = Validator.enum(data.get("sensitivity_level", "medium"), ["low", "medium", "high", "critical"], "sensitivity level")
        content = str(data.get("content", ""))
        if not title:
            raise ValidationError("Resource title is required.")
        simulated = {
            "owner_id": actor_id, "department": department,
            "classification_level": level, "sensitivity_level": sensitivity,
        }
        self.authz.authorize(actor_id, "create", simulated)

        stored_name = original_name = mime_type = None
        file_size = None
        if upload and upload.filename:
            original_name = Path(upload.filename).name
            extension = Path(original_name).suffix.lower().lstrip(".")
            allowed = SECURITY_CONFIG["upload"]["allowed_extensions"]
            if extension not in allowed:
                raise ValidationError(f"File type not permitted. Allowed: {', '.join(allowed)}")
            self.storage.mkdir(parents=True, exist_ok=True)
            stored_name = f"{secrets.token_hex(16)}.{extension}"
            dest = self.storage / stored_name
            upload.save(dest)
            file_size = dest.stat().st_size
            if file_size <= 0 or file_size > int(SECURITY_CONFIG["upload"]["max_bytes"]):
                dest.unlink(missing_ok=True)
                raise ValidationError("Uploaded file exceeds maximum allowed size (5 MB).")
            import mimetypes
            mime_type = mimetypes.guess_type(original_name)[0] or "application/octet-stream"

        resource_id = self.db.insert(
            """INSERT INTO resources
               (uuid, title, description, resource_type, content, file_path, original_filename,
                mime_type, file_size, owner_id, department, classification_level, classification_label, sensitivity_level)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                str(uuid.uuid4()), title, description, resource_type, content, stored_name,
                original_name, mime_type, file_size, actor_id, department, level, self.mac.label(level), sensitivity,
            ),
        )
        self.audit.log("resource_created", "resource", "create", "GRANTED", actor_id, resource_id=resource_id,
                       reason=f"Created {self.mac.label(level)} resource '{title}'.")
        return resource_id

    def update(self, resource_id: int, actor_id: int, title: str, description: str, content: str) -> None:
        resource = self.find(resource_id)
        if resource is None:
            raise ValidationError("Resource not found.")
        self.authz.authorize(actor_id, "update", resource)
        title = Validator.sanitize_text(title, 160)
        if not title:
            raise ValidationError("Title cannot be empty.")
        self.db.execute(
            "UPDATE resources SET title = %s, description = %s, content = %s WHERE id = %s",
            (title, Validator.sanitize_text(description, 1000), content, resource_id),
        )
        self.audit.log("resource_updated", "resource", "update", "GRANTED", actor_id, resource_id=resource_id,
                       reason=f"Updated content of resource '{title}'.")

    def delete(self, resource_id: int, actor_id: int) -> None:
        resource = self.find(resource_id)
        if resource is None:
            raise ValidationError("Resource not found.")
        self.authz.authorize(actor_id, "delete", resource)
        if resource.get("file_path"):
            stored = self.storage / Path(str(resource["file_path"])).name
            stored.unlink(missing_ok=True)
        self.db.execute("DELETE FROM resources WHERE id = %s", (resource_id,))
        self.audit.log("resource_deleted", "resource", "delete", "GRANTED", actor_id,
                       reason=f"Deleted resource '{resource['title']}' (ID {resource_id}).", severity="medium")

    def protected_file(self, resource: dict[str, Any]) -> Path | None:
        if not resource.get("file_path"):
            return None
        path = self.storage / Path(str(resource["file_path"])).name
        return path if path.is_file() else None


class RateLimiter:
    def __init__(self, db: Database, audit: AuditLogger) -> None:
        self.db, self.audit = db, audit

    def assert_allowed(self, identifier: str, user: dict[str, Any] | None) -> None:
        ip = request.remote_addr or "127.0.0.1"
        max_attempts = int(self._setting("max_failed_attempts", "5"))
        if user:
            if user["status"] in {"suspended", "inactive"}:
                raise AuthenticationError("This account is disabled. Contact a Security Administrator.", 403)
            if user.get("locked_until"):
                locked_until = user["locked_until"]
                if hasattr(locked_until, "timestamp") and locked_until.timestamp() > time.time():
                    seconds = int(locked_until.timestamp() - time.time())
                    self.audit.log("login_blocked_lockout", "auth", "login", "DENIED", int(user["id"]),
                                   str(user["username"]), reason="Account temporarily locked.", severity="high")
                    raise AuthenticationError(f"Account temporarily locked due to repeated failed attempts. Retry in {seconds} seconds.", 429)
                if user["status"] == "locked":
                    self.db.execute(
                        "UPDATE users SET status = 'active', failed_login_attempts = 0, locked_until = NULL WHERE id = %s",
                        (user["id"],),
                    )
        row = self.db.fetch_one(
            """SELECT COUNT(*) AS cnt FROM login_attempts WHERE ip_address = %s AND success = 0
               AND attempted_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)""",
            (ip,),
        )
        if int((row or {}).get("cnt", 0)) >= max_attempts * 3:
            self.audit.create_alert_once(
                int(user["id"]) if user else None, "ip_brute_force", "critical",
                "High-Volume Brute Force Detected from IP",
                f"IP {ip} exceeded repeated failed login attempts in 10 minutes.", ip,
            )
            raise AuthenticationError("Too many failed login attempts from this network address. Please wait before trying again.", 429)

    def record_failure(self, identifier: str, user: dict[str, Any] | None) -> int:
        ip = request.remote_addr or "127.0.0.1"
        self.db.execute(
            """INSERT INTO login_attempts (identifier, ip_address, user_agent, success, failure_reason)
               VALUES (%s, %s, %s, 0, 'Invalid credentials')""",
            (identifier[:120], ip, request.user_agent.string[:500]),
        )
        attempts = 1
        if user:
            attempts = int(user["failed_login_attempts"]) + 1
            max_attempts = int(self._setting("max_failed_attempts", "5"))
            if attempts >= max_attempts:
                lockout = int(self._setting("lockout_seconds", "300"))
                self.db.execute(
                    """UPDATE users SET failed_login_attempts = %s, status = 'locked',
                       locked_until = DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s SECOND) WHERE id = %s""",
                    (attempts, lockout, user["id"]),
                )
                self.audit.create_alert_once(
                    int(user["id"]), "account_lockout", "high", "Account Locked After Brute-Force Threshold",
                    f"Account '{user['username']}' locked after {attempts} failed attempts.", ip,
                )
            else:
                self.db.execute("UPDATE users SET failed_login_attempts = %s WHERE id = %s", (attempts, user["id"]))
        self.audit.log("login_failed", "auth", "login", "DENIED", int(user["id"]) if user else None,
                       user["username"] if user else identifier[:50], reason="Invalid credentials.",
                       severity="high" if user and attempts >= int(self._setting("max_failed_attempts", "5")) else "medium")
        return attempts

    def record_success(self, user: dict[str, Any]) -> None:
        ip = request.remote_addr or "127.0.0.1"
        self.db.execute(
            """INSERT INTO login_attempts (identifier, ip_address, user_agent, success, failure_reason)
               VALUES (%s, %s, %s, 1, NULL)""",
            (user["username"], ip, request.user_agent.string[:500]),
        )
        self.db.execute(
            """UPDATE users SET failed_login_attempts=0, locked_until=NULL,
               status=IF(status='locked','active',status), last_login_at=UTC_TIMESTAMP(),
               last_login_ip=%s WHERE id=%s""",
            (ip, user["id"]),
        )

    def _setting(self, name: str, default: str) -> str:
        row = self.db.fetch_one("SELECT setting_value FROM system_settings WHERE setting_key = %s", (name,))
        return str(row["setting_value"]) if row else default


class AuthService:
    def __init__(
        self, db: Database, session: SessionManager, audit: AuditLogger, rate: RateLimiter, totp: Totp,
        rbac: RbacService, security_config: dict[str, Any] | None = None,
    ) -> None:
        self.db, self.session, self.audit, self.rate, self.totp = db, session, audit, rate, totp
        self.rbac = rbac
        self.security = security_config or SECURITY_CONFIG

    def setting(self, key: str, default: str = "0") -> str:
        row = self.db.fetch_one("SELECT setting_value FROM system_settings WHERE setting_key = %s", (key,))
        return str(row["setting_value"]) if row else default

    def login(self, identifier: str, password: str, env: dict[str, Any]) -> dict[str, Any]:
        identifier = identifier.strip()
        if not identifier or not password:
            raise ValidationError("Username/email and password are required.")
        user = self.db.fetch_one(
            "SELECT * FROM users WHERE username = %s OR email = %s LIMIT 1",
            (identifier, identifier.lower()),
        )
        self.rate.assert_allowed(identifier, user)
        if user is None or not Passwords.verify(str(user["password_hash"]), password):
            attempts = self.rate.record_failure(identifier, user)
            if attempts > 1:
                time.sleep(min(2 ** max(0, attempts - 2), 3))
            raise AuthenticationError("Invalid username/email or password.", 401)
        if not user["password_hash"].startswith(("$argon2", "$2a$", "$2b$", "$2y$")):
            raise AuthenticationError("Stored password hash uses an unsupported format.", 500)
        self.rate.record_success(user)
        user_id = int(user["id"])
        mfa = self.db.fetch_one("SELECT * FROM mfa_settings WHERE user_id = %s", (user_id,)) or {}
        mandatory = bool(mfa.get("is_required")) or self.is_mfa_mandatory(user_id)
        if mfa.get("is_enabled"):
            self.session.establish_authenticated_session(user_id, env, False)
            self.audit.log("login_primary_ok_mfa_pending", "auth", "login", "INFO", user_id, user["username"],
                           reason="Primary authentication succeeded; awaiting TOTP verification.")
            return {"status": "mfa_required", "user_id": user_id}
        if mandatory:
            self.session.establish_authenticated_session(user_id, env, False)
            self.session.set("auth_stage", "mfa_enroll_required")
            self.audit.log("login_primary_ok_mfa_enroll_required", "mfa", "login", "INFO", user_id, user["username"],
                           reason="Mandatory MFA enrollment required before access.")
            return {"status": "mfa_enroll_required", "user_id": user_id}
        self.session.establish_authenticated_session(user_id, env, False)
        self.session.set("auth_stage", "authenticated")
        self.audit.log("login_success", "auth", "login", "GRANTED", user_id, user["username"],
                       reason="Authenticated without MFA.")
        return {"status": "authenticated", "user_id": user_id}

    def verify_mfa(self, user_id: int, code: str, recovery: bool = False) -> bool:
        mfa = self.db.fetch_one(
            "SELECT * FROM mfa_settings WHERE user_id = %s AND is_enabled = 1", (user_id,)
        )
        user = self.db.fetch_one("SELECT id, username FROM users WHERE id = %s", (user_id,))
        if mfa is None or user is None:
            raise AuthenticationError("MFA is not configured for this account.", 400)
        verified = False
        if recovery:
            cleaned = code.strip().upper()
            rows = self.db.fetch_all(
                "SELECT id, code_hash FROM recovery_codes WHERE user_id = %s AND is_used = 0", (user_id,)
            )
            for row in rows:
                if Passwords.verify(str(row["code_hash"]), cleaned):
                    self.db.execute(
                        "UPDATE recovery_codes SET is_used = 1, used_at = UTC_TIMESTAMP() WHERE id = %s",
                        (row["id"],),
                    )
                    verified = True
                    break
        else:
            if not mfa.get("secret_encrypted") or not mfa.get("secret_iv") or not mfa.get("secret_tag"):
                raise AuthenticationError("MFA secret is missing. Contact an administrator for reset.", 500)
            secret = self.totp.decrypt_secret(mfa["secret_encrypted"], mfa["secret_iv"], mfa["secret_tag"])
            verified = self.totp.verify(secret, code)
        if not verified:
            self.audit.log("mfa_failed", "mfa", "verify_recovery" if recovery else "verify_totp", "DENIED",
                           user_id, user["username"], reason="Invalid MFA verification code.", severity="high")
            return False
        self.db.execute("UPDATE mfa_settings SET last_verified_at = UTC_TIMESTAMP() WHERE user_id = %s", (user_id,))
        self.session.mark_mfa_verified()
        self.session.rotate()
        self.audit.log("mfa_verified", "mfa", "verify_recovery" if recovery else "verify_totp", "GRANTED",
                       user_id, user["username"], reason="MFA verification completed.")
        return True

    def begin_mfa_enrollment(self, user_id: int) -> dict[str, str]:
        user = self.db.fetch_one("SELECT id, username, email FROM users WHERE id = %s", (user_id,))
        if user is None:
            raise AuthenticationError("User not found.", 404)
        secret = self.totp.generate_secret(20)
        self.session.set("pending_mfa_secret", secret)
        return {"secret": secret, "otpauth_uri": self.totp.otp_uri(user["email"], secret)}

    def confirm_mfa_enrollment(self, user_id: int, code: str) -> list[str]:
        secret = self.session.get("pending_mfa_secret", "")
        if not secret:
            raise ValidationError("MFA enrollment session expired. Generate a new secret first.")
        if not self.totp.verify(str(secret), code):
            raise AuthenticationError("Verification code did not match your authenticator app. Check device clock and try again.", 400)
        ciphertext, iv, tag = self.totp.encrypt_secret(str(secret))
        plain, hashes = self.totp.generate_recovery_codes(int(self.security["mfa"]["recovery_code_count"]))
        self.db.begin()
        try:
            self.db.execute(
                """INSERT INTO mfa_settings
                   (user_id, is_enabled, secret_encrypted, secret_iv, secret_tag, enrolled_at, last_verified_at)
                   VALUES (%s, 1, %s, %s, %s, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                   ON DUPLICATE KEY UPDATE is_enabled=1, secret_encrypted=VALUES(secret_encrypted),
                   secret_iv=VALUES(secret_iv), secret_tag=VALUES(secret_tag),
                   enrolled_at=UTC_TIMESTAMP(), last_verified_at=UTC_TIMESTAMP()""",
                (user_id, ciphertext, iv, tag),
            )
            self.db.execute("DELETE FROM recovery_codes WHERE user_id = %s", (user_id,))
            for hashed in hashes:
                self.db.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (%s, %s)", (user_id, hashed))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.session.remove("pending_mfa_secret")
        self.session.mark_mfa_verified()
        self.audit.log("mfa_enrolled", "mfa", "enroll", "GRANTED", user_id,
                       reason="TOTP MFA enrolled and recovery codes generated.")
        return plain

    def reset_mfa(self, target_id: int, actor_id: int) -> None:
        self.db.begin()
        try:
            self.db.execute(
                """UPDATE mfa_settings SET is_enabled=0, secret_encrypted=NULL, secret_iv=NULL,
                   secret_tag=NULL, enrolled_at=NULL WHERE user_id=%s""",
                (target_id,),
            )
            self.db.execute("DELETE FROM recovery_codes WHERE user_id = %s", (target_id,))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        if target_id != actor_id:
            self.session.revoke_user_sessions(target_id)
        else:
            self.session.set("mfa_verified", False)
        self.audit.log("mfa_reset", "mfa", "reset", "INFO", actor_id,
                       reason=f"MFA disabled/reset for user ID {target_id}.", severity="medium")

    def register(self, data: dict[str, Any]) -> int:
        if self.setting("allow_self_registration", "0") != "1":
            raise AuthenticationError("Self-registration is disabled by system policy. Contact a Security Administrator.", 403)
        username = Validator.username(str(data.get("username", "")))
        email = Validator.email(str(data.get("email", "")))
        full_name = Validator.sanitize_text(data.get("full_name"), 120)
        password = str(data.get("password", ""))
        if not full_name:
            raise ValidationError("Full name is required.")
        Validator.password_strength(password, int(self.security["auth"]["password_min_length"]))
        if self.db.fetch_one("SELECT id FROM users WHERE username=%s OR email=%s", (username, email)):
            raise ValidationError("Username or email is already registered.")
        self.db.begin()
        try:
            user_id = self.db.insert(
                """INSERT INTO users (username, email, full_name, password_hash, status, password_changed_at)
                   VALUES (%s, %s, %s, %s, 'active', UTC_TIMESTAMP())""",
                (username, email, full_name, Passwords.hash(password)),
            )
            guest = self.db.fetch_one("SELECT id FROM roles WHERE slug='guest'")
            if guest:
                self.db.execute("INSERT INTO user_roles (user_id, role_id) VALUES (%s, %s)", (user_id, guest["id"]))
            self.db.execute(
                """INSERT INTO user_attributes
                   (user_id, department, designation, clearance_level, clearance_label, employment_status)
                   VALUES (%s, 'External', 'Registered Guest', 1, 'Public', 'contractor')""",
                (user_id,),
            )
            self.db.execute("INSERT INTO mfa_settings (user_id, is_enabled, is_required) VALUES (%s, 0, 0)", (user_id,))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.audit.log("user_registered", "auth", "register", "INFO", user_id, username,
                       reason="Self-registered with least-privilege Guest role.")
        return user_id

    def change_password(self, user_id: int, current: str, new_password: str) -> None:
        user = self.db.fetch_one("SELECT id, username, password_hash FROM users WHERE id=%s", (user_id,))
        if user is None or not Passwords.verify(str(user["password_hash"]), current):
            self.audit.log("password_change_failed", "auth", "change_password", "DENIED", user_id,
                           user["username"] if user else None, reason="Incorrect current password.", severity="medium")
            raise AuthenticationError("Current password is incorrect.", 401)
        Validator.password_strength(new_password, int(self.security["auth"]["password_min_length"]))
        self.db.execute(
            "UPDATE users SET password_hash=%s, password_changed_at=UTC_TIMESTAMP() WHERE id=%s",
            (Passwords.hash(new_password), user_id),
        )
        self.session.revoke_user_sessions(user_id, self.session.session_hash)
        self.audit.log("password_changed", "auth", "change_password", "GRANTED", user_id,
                       user["username"], reason="Password updated and other sessions revoked.")

    def request_password_reset(self, email: str) -> str | None:
        email = Validator.email(email)
        user = self.db.fetch_one(
            "SELECT id, username FROM users WHERE email=%s AND status='active'", (email,)
        )
        if user is None:
            self.audit.log("password_reset_unknown_email", "auth", "password_reset_request", "INFO",
                           username=email, reason="Reset requested for non-existent/inactive email.")
            return None
        token = secrets.token_hex(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        self.db.execute("UPDATE password_resets SET used_at=UTC_TIMESTAMP() WHERE user_id=%s AND used_at IS NULL", (user["id"],))
        self.db.execute(
            """INSERT INTO password_resets (user_id, token_hash, expires_at)
               VALUES (%s, %s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s SECOND))""",
            (user["id"], token_hash, int(self.security["auth"]["reset_token_ttl_seconds"])),
        )
        self.audit.log("password_reset_requested", "auth", "password_reset_request", "INFO",
                       int(user["id"]), user["username"], reason="Single-use password reset token issued.")
        return token

    def complete_password_reset(self, token: str, new_password: str) -> None:
        if not token.strip():
            raise ValidationError("Reset token is required.")
        Validator.password_strength(new_password, int(self.security["auth"]["password_min_length"]))
        token_hash = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
        row = self.db.fetch_one(
            """SELECT pr.*, u.username FROM password_resets pr JOIN users u ON u.id=pr.user_id
               WHERE pr.token_hash=%s AND pr.used_at IS NULL AND pr.expires_at>UTC_TIMESTAMP() LIMIT 1""",
            (token_hash,),
        )
        if row is None:
            raise AuthenticationError("Password reset token is invalid or has expired.", 400)
        user_id = int(row["user_id"])
        self.db.begin()
        try:
            self.db.execute(
                """UPDATE users SET password_hash=%s, status='active', failed_login_attempts=0,
                   locked_until=NULL, password_changed_at=UTC_TIMESTAMP() WHERE id=%s""",
                (Passwords.hash(new_password), user_id),
            )
            self.db.execute("UPDATE password_resets SET used_at=UTC_TIMESTAMP() WHERE id=%s", (row["id"],))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.session.revoke_user_sessions(user_id)
        self.audit.log("password_reset_completed", "auth", "password_reset", "GRANTED", user_id,
                       row["username"], reason="Password reset completed and active sessions revoked.")

    def logout(self) -> None:
        user_id = self.session.user_id()
        if user_id:
            self.audit.log("logout", "auth", "logout", "INFO", user_id, reason="User signed out and session invalidated.")
        self.session.destroy()

    def is_mfa_mandatory(self, user_id: int) -> bool:
        if self.setting("require_mfa_for_admins", "1") != "1":
            return False
        return self.db.fetch_one(
            """SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id
               WHERE ur.user_id=%s AND r.slug IN ('super_admin','security_admin') LIMIT 1""",
            (user_id,),
        ) is not None


class MonitoringService:
    def __init__(self, db: Database) -> None:
        self.db = db

    def dashboard_stats(self) -> dict[str, Any]:
        def count(sql: str) -> int:
            row = self.db.fetch_one(sql)
            return int((row or {}).get("c", 0))
        total_users = count("SELECT COUNT(*) AS c FROM users")
        mfa_enabled = count("SELECT COUNT(*) AS c FROM mfa_settings WHERE is_enabled=1")
        return {
            "total_users": total_users,
            "total_resources": count("SELECT COUNT(*) AS c FROM resources"),
            "mfa_enabled_users": mfa_enabled,
            "mfa_completion_pct": round(mfa_enabled * 100 / total_users, 1) if total_users else 0,
            "failed_logins_24h": count("SELECT COUNT(*) AS c FROM audit_logs WHERE event_type='login_failed' AND created_at>=DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)"),
            "denied_access_24h": count("SELECT COUNT(*) AS c FROM audit_logs WHERE category='authz' AND decision='DENIED' AND created_at>=DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)"),
            "granted_access_24h": count("SELECT COUNT(*) AS c FROM audit_logs WHERE category='authz' AND decision='GRANTED' AND created_at>=DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)"),
            "open_alerts": count("SELECT COUNT(*) AS c FROM security_alerts WHERE is_resolved=0"),
        }

    def chart_data(self) -> dict[str, Any]:
        return {
            "decisions": self.db.fetch_all("SELECT decision, COUNT(*) AS total FROM audit_logs GROUP BY decision"),
            "classifications": self.db.fetch_all("SELECT classification_label, COUNT(*) AS total FROM resources GROUP BY classification_level, classification_label ORDER BY classification_level"),
            "categories": self.db.fetch_all("SELECT category, COUNT(*) AS total FROM audit_logs GROUP BY category ORDER BY total DESC"),
            "severities": self.db.fetch_all("SELECT severity, COUNT(*) AS total FROM audit_logs GROUP BY severity"),
        }

    def audit_logs(self, filters: dict[str, str], limit: int = 100) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        allowed = {
            "username": ("al.username LIKE %s", lambda value: f"%{value}%"),
            "category": ("al.category = %s", str),
            "decision": ("al.decision = %s", str),
            "severity": ("al.severity = %s", str),
            "date_from": ("DATE(al.created_at) >= %s", str),
            "date_to": ("DATE(al.created_at) <= %s", str),
        }
        for key, (clause, transform) in allowed.items():
            if filters.get(key):
                clauses.append(clause)
                params.append(transform(filters[key]))
        safe_limit = max(1, min(500, int(limit)))
        return self.db.fetch_all(
            f"""SELECT al.*, r.title AS resource_title FROM audit_logs al
                LEFT JOIN resources r ON r.id=al.resource_id
                WHERE {' AND '.join(clauses)} ORDER BY al.id DESC LIMIT {safe_limit}""",
            params,
        )

    def alerts(self, only_open: bool = False) -> list[dict[str, Any]]:
        where = " WHERE sa.is_resolved=0" if only_open else ""
        return self.db.fetch_all(
            f"""SELECT sa.*, u.username FROM security_alerts sa LEFT JOIN users u ON u.id=sa.user_id
                {where} ORDER BY sa.is_resolved, sa.id DESC LIMIT 100"""
        )

    def resolve_alert(self, alert_id: int, actor_id: int) -> None:
        self.db.execute(
            "UPDATE security_alerts SET is_resolved=1, resolved_by=%s, resolved_at=UTC_TIMESTAMP() WHERE id=%s",
            (actor_id, alert_id),
        )


class Services:
    def __init__(self, db: Database, session: SessionManager) -> None:
        self.db, self.session = db, session
        self.audit = AuditLogger(db)
        self.rbac = RbacService(db, self.audit)
        self.abac = AbacService(db, self.audit)
        self.dac = DacService(db, self.audit)
        self.mac = MacService(db, self.audit)
        self.authz = AuthorizationEngine(db, session, self.rbac, self.abac, self.dac, self.mac, self.audit)
        self.totp = Totp()
        self.rate = RateLimiter(db, self.audit)
        self.auth = AuthService(db, session, self.audit, self.rate, self.totp, self.rbac)
        self.resources = ResourceService(db, self.authz, self.mac, self.audit)
        self.monitoring = MonitoringService(db)

    def user_profile(self, user_id: int) -> dict[str, Any] | None:
        user = self.db.fetch_one(
            """SELECT u.*, ua.department, ua.designation, ua.clearance_level, ua.clearance_label,
                      ua.employment_status, ms.is_enabled AS mfa_enabled, ms.is_required AS mfa_required
               FROM users u LEFT JOIN user_attributes ua ON ua.user_id=u.id
               LEFT JOIN mfa_settings ms ON ms.user_id=u.id WHERE u.id=%s""",
            (user_id,),
        )
        if user is None:
            return None
        user["roles"] = self.rbac.get_user_roles(user_id)
        user["permissions"] = self.rbac.permission_slugs(user_id)
        return user
