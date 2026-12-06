# Lab 12 – Open-Ended 2

## Information Security

**Project:** SecureGate – Multi-Layer Access Control and Authentication System  
**Student name:** ______________________________  
**Registration number:** _______________________  
**Instructor:** ________________________________  
**Date:** ______________________________________

## 1. Task

Design and demonstrate a web-based information security system that protects user accounts and resources through layered authentication, authorization, and monitoring. The implementation uses SecureGate to demonstrate password-based login, optional or required time-based one-time password (TOTP) multi-factor authentication, role- and attribute-based controls, resource permissions, classification checks, secure sessions, and audit logging.

## 2. Implementation: Steps and Procedure

### 2.1 Technologies

- Python and Flask for the active web application
- MySQL/MariaDB for application, account, policy, and audit data
- HTML, CSS, Bootstrap, and JavaScript for the user interface
- RFC 6238 TOTP for authenticator-app MFA

### 2.2 Procedure

1. Start MySQL from the XAMPP Control Panel.
2. Open a terminal in the project directory and prepare dependencies if needed:

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. Initialize the database if it has not already been set up:

   ```powershell
   python setup_python.py
   ```

   Existing application data is preserved by the setup script.

4. Start the Flask application:

   ```powershell
   python app.py
   ```

5. Open `http://127.0.0.1:5000/login.php` and submit a demo username and password. The login page also demonstrates device-posture and network-zone context used by ABAC.
6. If MFA is enabled for the account, register its QR code with an authenticator application and submit the current six-digit code to confirm enrollment. Each account must use its own authenticator entry. Save any recovery codes securely.
7. After authentication, review the dashboard and request resources. The authorization engine evaluates the user's permissions, attributes, resource ACLs, classification, and current session context before granting access.
8. Review security events and decisions in the audit-log interface.

## 3. System Flowchart

```mermaid
flowchart TD
    U[User opens SecureGate] --> L[Login form]
    L --> V{Credentials valid?}
    V -- No --> F[Record failed attempt and show safe error]
    F --> L
    V -- Yes --> M{MFA enabled or required?}
    M -- Yes --> T[Verify TOTP or single-use recovery code]
    T --> T2{Code valid?}
    T2 -- No --> F2[Record MFA failure]
    F2 --> T
    T2 -- Yes --> S[Create verified session]
    M -- No --> S
    S --> R[User requests protected resource or action]
    R --> A{Authorization checks pass?}
    A --> RBAC[RBAC: role and permission]
    RBAC --> ABAC[ABAC: subject, resource, action, environment]
    ABAC --> DAC[DAC: ownership and resource ACL]
    DAC --> MAC[MAC: clearance and classification]
    MAC --> D{All required checks pass?}
    D -- No --> DENY[Deny by default]
    D -- Yes --> GRANT[Grant permitted action]
    DENY --> AUDIT[Record decision in audit log]
    GRANT --> AUDIT
    AUDIT --> END[Show result to user]
```

## 4. Screenshots

Screenshots below show the actual local application screens. The MFA screenshot is limited to the confirmation form; it intentionally omits the QR code and setup key because those are account secrets.

### 4.1 Login form

The login form contains username/email and password fields, plus the environment selectors used for the ABAC demonstration.

![SecureGate login form](lab12_screenshots/01-login.png)

### 4.2 Authenticated dashboard

The dashboard displays the signed-in user's role, clearance, MFA enrollment state, resource availability, and recent security activity.

![SecureGate dashboard](lab12_screenshots/02-dashboard.png)

### 4.3 MFA confirmation field

After starting enrollment, the user enters the current authenticator code in this field to confirm the setup.

![MFA confirmation form](lab12_screenshots/03-mfa-confirm.png)

## 5. Completed Solution and Lab Results

SecureGate provides a working web application demonstrating:

- Password-based authentication and rate-limiting/lockout controls.
- Per-account TOTP MFA enrollment and single-use recovery codes.
- RBAC, ABAC, DAC, and MAC checks combined with deny-by-default authorization.
- Protected resource delivery, server-tracked sessions, and CSRF protection.
- Security headers and audit records for authentication and authorization activity.

### Manual observations

| Check | Observation |
|---|---|
| Login page | Rendered with username, password, device-posture, and network-zone fields. |
| Demo login | `researcher2` authenticated successfully while MFA was not enrolled for that account. |
| Dashboard | Displayed role, clearance, MFA status, and recent activity. |
| MFA enrollment form | The authenticator-code confirmation field rendered after starting enrollment. |
| MFA activation | Not completed during screenshot capture; a valid current authenticator code must be submitted to activate MFA. |

### Conclusion

The lab demonstrates how multiple security controls work together rather than relying on a password alone. Authentication establishes the user identity; MFA adds a second factor; the authorization engine evaluates permissions and context; and audit logging records the result. The application is an educational local deployment and should be hardened before any production use.
