# SecureGate — System & Security Architecture

## 1. System Overview

**SecureGate** is a centralized Multi-Layer Access Control & Authentication System with a Flask/Python implementation, MySQL/MariaDB, Bootstrap 5, and Chart.js. The original PHP 8+ implementation remains alongside it during parity validation. It demonstrates how **Defense-in-Depth** combines entry protections, strong authentication + RFC 6238 TOTP MFA, four complementary access control models (**RBAC, ABAC, DAC, MAC**), session/data security, and continuous audit monitoring.

---

## 2. Defense-in-Depth 6-Layer Architecture

```mermaid
flowchart TD
    U[User / Client Request] --> L1
    subgraph L1 [Layer 1: Network & Application Entry Security]
        L1A[Apache .htaccess Directory Protection]
        L1B[SecurityHeaders: CSP, X-Frame-Options, Referrer-Policy, Nosniff]
        L1C[Route Guards & HTTPS Readiness]
    end
    L1 --> L2
    subgraph L2 [Layer 2: Authentication]
        L2A[Username/Email + Argon2id/Bcrypt Verification]
        L2B[RateLimiter: Progressive Delay & Account Lockout]
        L2C[TotpService: RFC 6238 TOTP + Recovery Codes]
    end
    L2 --> L3
    subgraph L3 [Layer 3: Centralized Authorization Engine - Deny-by-Default]
        L3A[1. Authenticated Session Check]
        L3B[2. MFA Enforcement Check]
        L3C[3. RBAC Role & Permission Check]
        L3D[4. ABAC Subject/Resource/Action/Env Policy Evaluation]
        L3E[5. DAC Ownership & Resource ACL Check]
        L3F[6. MAC Clearance vs Classification Check]
        L3G[7. Explicit Deny Rule Evaluation]
        L3H[8. Security Context Validation]
    end
    L3 --> L4
    subgraph L4 [Layer 4: Resource Protection]
        L4A[Mediated Access via resource_view.php]
        L4B[Non-Web-Accessible storage/resources/ Directory]
        L4C[Anti-IDOR UUID/ID Ownership & Classification Verification]
    end
    L4 --> L5
    subgraph L5 [Layer 5: Session & Data Security]
        L5A[SessionManager: HttpOnly, SameSite=Strict, Idle/Abs Timeout, DB Tracking]
        L5B[Csrf: Cryptographic Per-Session Tokens]
        L5C[PDO Prepared Statements + Validator + Output Escaping]
    end
    L5 --> L6
    subgraph L6 [Layer 6: Monitoring & Auditing]
        L6A[AuditLogger: Auth, MFA, AuthZ Decisions, Policy Changes]
        L6B[MonitoringService: Suspicious Activity Alerts & Lockout Triggers]
        L6C[Security Audit Dashboard & Chart.js Telemetry]
    end
```

---

## 3. Centralized Authorization Decision Flow

Every protected action (`read`, `create`, `update`, `delete`, `download`, `share`, or administrative actions) passes through `AuthorizationEngine::authorize()`:

```mermaid
flowchart LR
    REQ[Access Request: Subject + Action + Resource + Env] --> S1{1. Authenticated?}
    S1 -- No --> DENY[DENIED]
    S1 -- Yes --> S2{2. MFA Required & Verified?}
    S2 -- No --> DENY
    S2 -- Yes --> S3{3. Explicit DENY Policy?}
    S3 -- Yes --> DENY
    S3 -- No --> S4{4. RBAC Permits Action?}
    S4 -- No --> DENY
    S4 -- Yes --> S5{5. MAC Clearance Valid?}
    S5 -- No --> DENY
    S5 -- Yes --> S6{6. ABAC Policy Satisfied?}
    S6 -- No --> DENY
    S6 -- Yes --> S7{7. DAC Permits Resource?}
    S7 -- No --> DENY
    S7 -- Yes --> S8{8. Security Context Valid?}
    S8 -- No --> DENY
    S8 -- Yes --> GRANT[GRANTED]
    DENY --> LOG[AuditLogger::logDecision]
    GRANT --> LOG
```

> **Note on Deny-by-Default & Fail-Closed Evaluation**: All 8 checks are evaluated or short-circuited conservatively, and any missing attribute, expired session, or unconfigured rule results in `DENIED`. Even when all checks run to produce an educational policy summary breakdown, a failure in any mandatory layer forces the final verdict to `DENIED`.

---

## 4. Access Control Models Implemented

| Model | Enforcement Basis | Key Rules Implemented |
| :--- | :--- | :--- |
| **RBAC** | User roles & granular permissions | 6 predefined roles (`super_admin` to `guest`), effective permission resolution, anti-privilege-escalation checks (cannot assign role with higher hierarchy than actor). |
| **ABAC** | 4 attribute categories | Evaluates **Subject** (`department`, `designation`, `clearance_level`, `employment_status`), **Resource** (`owner_id`, `department`, `classification_level`, `sensitivity_level`), **Action** (`read`, `write`, `update`, `delete`, `download`, `share`), and **Environment** (`device_trusted`, `network_type`, `access_hour`, `mfa_verified`) against prioritized `ALLOW`/`DENY` policies. |
| **DAC** | Resource ownership & ACLs | Owners can view, share, and revoke granular permissions (`can_read`, `can_write`, `can_update`, `can_delete`, `can_download`, `can_share`) via `resource_permissions`, but cannot bypass MAC classifications or explicit DENY policies. |
| **MAC** | Security clearance vs classification | 5 hierarchical levels: `1=Public`, `2=Internal`, `3=Confidential`, `4=Secret`, `5=Top Secret`. Enforces simplified Bell-LaPadula confidentiality: **No Read Up** (`clearance >= classification`) and **No Write Down** (`clearance <= classification` on write/update unless explicitly exempted by `classification.manage` / `Super Administrator` policy). |

---

## 5. Authentication & MFA Sequence

```mermaid
sequenceDiagram
    actor User
    participant Login as login.php / AuthService
    participant Rate as RateLimiter
    participant DB as MySQL (PDO)
    participant MFA as mfa_verify.php / TotpService
    participant Audit as AuditLogger

    User->>Login: Submit username/email + password + CSRF token
    Login->>Rate: Check IP & identifier lockout/delay
    alt Locked out
        Rate-->>Login: Reject with safe cooldown message
        Login->>Audit: Log auth_lockout (high)
    else Allowed
        Login->>DB: Fetch user by username/email
        Login->>Login: password_verify(password, password_hash)
        alt Invalid password
            Login->>Rate: Record failed attempt & increment counter
            Login->>Audit: Log login_failed (medium)
            Login-->>User: Generic invalid credentials error
        else Valid password
            Login->>Rate: Reset failed counter
            Login->>DB: Regenerate session ID & create user_sessions row
            alt MFA Enabled or Required
                Login-->>User: Redirect to mfa_verify.php (or mfa enrollment)
                User->>MFA: Submit 6-digit TOTP or Recovery Code
                MFA->>DB: Decrypt AES-256-GCM TOTP secret & verify RFC 6238
                MFA->>DB: Mark session mfa_verified = 1
                MFA->>Audit: Log mfa_verified (low)
                MFA-->>User: Redirect to dashboard.php
            else MFA Not Required
                Login->>Audit: Log login_success (low)
                Login-->>User: Redirect to dashboard.php
            end
        end
    end
```

---

## 6. Entity-Relationship (ER) Overview

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : has
    ROLES ||--o{ USER_ROLES : assigned_to
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : mapped_in
    USERS ||--|| USER_ATTRIBUTES : possesses
    USERS ||--o| MFA_SETTINGS : configures
    USERS ||--o{ RECOVERY_CODES : owns
    USERS ||--o{ USER_SESSIONS : establishes
    USERS ||--o{ RESOURCES : owns
    RESOURCES ||--o{ RESOURCE_ATTRIBUTES : tagged_with
    RESOURCES ||--o{ RESOURCE_PERMISSIONS : shared_via_dac
    USERS ||--o{ RESOURCE_PERMISSIONS : granted_dac
    ACCESS_POLICIES ||--o{ POLICY_CONDITIONS : contains
    USERS ||--o{ AUDIT_LOGS : generates
    RESOURCES ||--o{ AUDIT_LOGS : referenced_in
    USERS ||--o{ SECURITY_ALERTS : triggers
```

---

## 7. Data Flow & Use Case Summary

- **Use Cases**:
  - *Standard User / Researcher / Employee / Guest*: Authenticate, enroll/verify TOTP MFA, view personal dashboard, create/read/download authorized resources, share owned resources via DAC, inspect authorization decisions.
  - *Security Administrator*: Manage ABAC policies, assign MAC classifications, inspect Audit Logs, resolve Security Alerts.
  - *Super Administrator*: Manage users, roles, permissions, global MFA/lockout/registration settings, and full system oversight.
- **Data Flow (DFD Level 1)**:
  1. HTTP Request -> `bootstrap.php` (Layer 1 Security Headers + Layer 5 Session & CSRF).
  2. Auth endpoints -> `AuthService` + `RateLimiter` + `TotpService` -> `users`, `mfa_settings`, `user_sessions`, `audit_logs`.
  3. Protected actions -> `AuthorizationEngine` -> `RbacService`, `AbacService`, `DacService`, `MacService` -> `AuditLogger`.
  4. Resource delivery -> `ResourceService` -> `resources` + `storage/resources/` -> stream/render only after `GRANTED` decision.
