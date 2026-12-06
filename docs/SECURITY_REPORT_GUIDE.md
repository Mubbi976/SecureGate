# SecureGate — Formal Project Report Reference Guide

This document consolidates the academic specifications, diagrams, database design, testing methodology, and limitations aligned directly with the implemented SecureGate codebase.

---

## 1. Problem Statement
Modern organizations store digital assets across varying sensitivity tiers (Public to Top Secret). Relying on a single access check—such as basic role checks or URL obscurity—leaves systems vulnerable to privilege escalation, lateral movement, insider data leakage, and credential stuffing. A multi-layered architecture is required where authentication strength, role permissions, contextual attributes, discretionary sharing, and mandatory clearance rules are enforced centrally under a **Deny-by-Default** policy.

## 2. Objectives & Scope
- Implement a practical, database-backed **6-Layer Defense-in-Depth** web application in PHP 8+ and MySQL.
- Combine **RBAC, ABAC, DAC, and MAC** in a single `AuthorizationEngine` (`src/Services/AuthorizationEngine.php`).
- Enforce real **RFC 6238 TOTP MFA** (`src/Services/TotpService.php`) with local QR code rendering (`src/Helpers/QrCode.php`) and encrypted secrets at rest.
- Protect files and records against direct URL / IDOR access (`public/resource_view.php`, `storage/.htaccess`).
- Provide continuous telemetry, suspicious-activity alerting, and an interactive **Scenario Test Lab** (`public/test_scenarios.php`).

## 3. Functional & Non-Functional Requirements

### Functional Requirements
- **FR-1**: Authenticate users by username or email + password with brute-force lockout (`AuthService`, `RateLimiter`).
- **FR-2**: Enroll, verify, and reset TOTP MFA and single-use recovery codes (`TotpService`, `security_settings.php`).
- **FR-3**: Manage roles, permissions, user attributes, and clearances (`RbacService`, `access_control.php`).
- **FR-4**: Create, toggle, and evaluate 4-category ABAC policies (`AbacService`, `policies.php`).
- **FR-5**: Manage resource ownership, discretionary sharing, and protected downloads (`DacService`, `ResourceService`).
- **FR-6**: Enforce 5-tier MAC clearance (`Public`..`Top Secret`) with No-Read-Up and No-Write-Down (`MacService`).
- **FR-7**: Persist and visualize all authentication and authorization decisions (`AuditLogger`, `MonitoringService`, `audit_logs.php`).

### Non-Functional Requirements
- **NFR-1 (Security)**: Fail-closed authorization, Argon2id/Bcrypt hashing, AES-256-GCM secret encryption, PDO prepared statements, strict CSP & CSRF protection.
- **NFR-2 (Maintainability)**: Modular OOP separation across `Core/`, `Services/`, `Helpers/`, and `public/`.
- **NFR-3 (Usability)**: Responsive Bootstrap 5 cybersecurity interface with transparent 8-step access decision explanations.

---

## 4. Diagrams for Report Inclusion

### A. Use Case Diagram
```mermaid
flowchart LR
    Guest([Guest / Employee]) --> UC1(Sign In & Manage Session)
    Guest --> UC2(Enroll & Verify TOTP MFA)
    Guest --> UC3(Access Permitted Resources)
    Researcher([Researcher / Manager]) --> UC3
    Researcher --> UC4(Create Resources & Share via DAC)
    SecAdmin([Security Administrator]) --> UC5(Manage ABAC Policies & MAC Labels)
    SecAdmin --> UC6(Monitor Audit Logs & Resolve Alerts)
    SuperAdmin([Super Administrator]) --> UC5
    SuperAdmin --> UC6
    SuperAdmin --> UC7(Manage Users, Roles & System Settings)
```

### B. Data Flow Diagram (Level 1)
```mermaid
flowchart TD
    User((User Browser)) -->|HTTPS/HTTP + CSRF| Entry[Layer 1: bootstrap.php & SecurityHeaders]
    Entry -->|Credentials / TOTP| Auth[Layer 2: AuthService + RateLimiter + TotpService]
    Auth <-->|users, mfa_settings, user_sessions| DB[(MySQL Database)]
    Entry -->|Protected Action| AuthZ[Layer 3: AuthorizationEngine]
    AuthZ <-->|roles, policies, ACLs, clearances| DB
    AuthZ -->|GRANTED| Res[Layer 4: ResourceService & resource_view.php]
    Res <-->|Encrypted/Protected Files| Store[(storage/resources/)]
    Auth -->|Auth Events| Audit[Layer 6: AuditLogger & MonitoringService]
    AuthZ -->|Decision + 8-Step Summary| Audit
    Audit -->|audit_logs, security_alerts| DB
```

### C. Core Service Class Diagram (UML)
```mermaid
classDiagram
    class AuthorizationEngine {
        +evaluate(userId, action, resource, overrideEnv, logDecision) array
        +authorizeOrFail(userId, action, resource, overrideEnv) array
    }
    class RbacService {
        +evaluate(userId, permissionSlug) array
        +assignRoleToUser(targetUserId, roleId, actorUserId) void
    }
    class AbacService {
        +evaluate(subjectAttrs, resourceAttrs, action, envAttrs) array
        +createPolicy(policyData, conditions, actorUserId) int
    }
    class DacService {
        +evaluate(userId, resource, action) array
        +grantPermission(resourceId, targetUserId, perms, actorUserId) void
    }
    class MacService {
        +evaluate(userClearance, resourceClassification, action, allowWriteDown) array
        +setResourceClassification(resourceId, newLevel, actorUserId, hasPerm) void
    }
    AuthorizationEngine --> RbacService
    AuthorizationEngine --> AbacService
    AuthorizationEngine --> DacService
    AuthorizationEngine --> MacService
```

---

## 5. Security Testing Matrix (Scenarios 1–10)

| Scenario | Description | Expected Outcome | Verification Module |
| :--- | :--- | :--- | :--- |
| 1 | Valid password + TOTP MFA verification | Session upgraded to MFA-verified | `test_auth_mfa.php`, `test_scenarios.php` |
| 2 | `researcher1` accesses Confidential Resource 3 | `GRANTED` (all 8 steps PASS) | `test_authz_combined.php`, `test_scenarios.php` |
| 3 | `guest1` attempts `create` without role permission | `DENIED` at Step 3 (RBAC) | `test_rbac.php`, `test_scenarios.php` |
| 4 | `employee1` (L2) attempts Secret Resource 4 (L4) | `DENIED` at Step 6 (MAC No Read Up) | `test_mac.php`, `test_authz_combined.php` |
| 5 | Owner shares Resource 3 with `mgr_ops` via DAC | `GRANTED` via DAC ACL + MAC L3 | `test_dac.php`, `test_authz_combined.php` |
| 6 | `researcher1` on untrusted device accesses L3 resource | `DENIED` at Step 4/7 (ABAC Explicit DENY) | `test_abac.php`, `test_authz_combined.php` |
| 7 | `superadmin` attempts `policy.manage` without MFA | `DENIED` at Step 2 (MFA required) | `test_authz_combined.php`, `test_scenarios.php` |
| 8 | Direct URL access to `resource_view.php?id=5` unauthenticated | HTTP 403 `DENIED` at Step 1 | `resource_view.php`, `test_scenarios.php` |
| 9 | 5 consecutive failed logins | Account locked + `security_alerts` raised | `test_auth_mfa.php`, `test_scenarios.php` |
| 10 | Every GRANTED / DENIED access decision logged | Recorded in `audit_logs` with summary | `audit_logs.php`, `test_authz_combined.php` |

---

## 6. Limitations & Future Enhancements

### Educational Limitations
1. Environment attributes (`device_trusted`, `network_type`) are selectable in the login/test harness for academic demonstration rather than verified via hardware attestation or mTLS.
2. Local password reset displays a demo URL when `env = local` due to the absence of an SMTP server in XAMPP.
3. Application encryption key resides on disk (`config/.app.key`) instead of an HSM/KMS.
4. No external SIEM log forwarding; audit records are stored locally in MySQL.

### Future Enhancements
1. WebAuthn / FIDO2 hardware security key support alongside TOTP MFA.
2. Automated mTLS / Zero-Trust Network Access (ZTNA) proxy integration for cryptographic device posture.
3. Append-only cryptographic hash-chaining of `audit_logs` rows for tamper-evident forensic integrity.
4. Real-time syslog / OpenTelemetry export to external SIEM platforms.
