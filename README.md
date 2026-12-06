# SecureGate — Multi-Layer Access Control & Authentication System

**SecureGate** is a centralized cybersecurity management and access-control web application built for university cybersecurity instruction and Defense-in-Depth demonstration. It integrates **RBAC**, **ABAC**, **DAC**, **MAC**, **RFC 6238 TOTP Multi-Factor Authentication**, a **Deny-by-Default Central Authorization Engine**, protected resource mediation, and real-time security audit logging.

## Python Flask Migration

A Flask implementation is available alongside the original PHP application. It retains the existing MySQL schema, data, encryption key, and PHP password-hash compatibility. The PHP files remain in place until the Python version has been fully parity-checked.

1. Start **MySQL** in XAMPP. Apache is not required for the Flask server.
2. Install the Python dependencies:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```
3. Initialize a new database if needed, then start the application:
   ```powershell
   python setup_python.py
   python app.py
   ```
   `setup_python.py` leaves any database that already contains application tables unchanged.
4. Open **http://127.0.0.1:5000/**. Demo users and passwords are the same as the existing PHP installation; MFA-enabled users continue to use their existing authenticator secrets.

Run the Python tests with:

```powershell
python -m unittest discover -s tests_python -v
```

The original PHP setup and test instructions below remain available while migration parity is being validated.

---

## Technology Stack

- **Backend**: Flask 3.1+ and Python 3.10+ with parameterized MySQL queries. The legacy PHP 8+ implementation is retained in parallel.
- **Database**: MySQL 8+ / MariaDB 10.4+ (XAMPP compatible)
- **Frontend**: HTML5, CSS3, Bootstrap 5.3, Bootstrap Icons, Chart.js 4, CSP-compliant vanilla JavaScript
- **Cryptography & Auth**: Argon2id (or Bcrypt cost 12 fallback) password hashing, AES-256-GCM encrypted TOTP secrets at rest, SHA-256 hashed password reset tokens & session IDs, cryptographic CSRF tokens

---

## Project Structure

```text
SecureGate/
├── config/                  # Runtime & security policy configuration (.htaccess protected)
├── database/                # schema.sql, seed.sql, and setup.php CLI seeder
├── docs/                    # ARCHITECTURE.md & SECURITY_REPORT_GUIDE.md
├── public/                  # Web root (login, MFA, dashboard, resources, policies, audit, test lab)
│   └── assets/              # CSS & CSP-compliant JS
├── src/
│   ├── Core/                # Database, SecurityHeaders, SessionManager, Csrf, Validator, RateLimiter
│   ├── Helpers/             # Autoloader bootstrap, UI layout helper, local SVG QrCode generator
│   └── Services/            # AuthService, TotpService, RbacService, AbacService, DacService, MacService,
│                            # AuthorizationEngine, ResourceService, AuditLogger, MonitoringService
├── storage/resources/       # Protected uploaded files outside public web root (.htaccess denied)
├── tests/                   # Original PHP CLI test suites (retained for parity checking)
├── tests_python/            # Python migration tests
├── securegate/              # Python configuration, database, security, session, and services
├── templates/               # Flask/Jinja web pages
├── app.py                   # Flask application and route handlers
└── requirements.txt         # Python runtime dependencies
```

---

## Installation & Setup (XAMPP / Windows)

1. **Place the project in XAMPP `htdocs`** (or configure an Apache VirtualHost pointing to `SecureGate/`):
   - Recommended path: `C:\xampp\htdocs\SecureGate`
   - Or keep in your workspace and create an Apache `Alias` / VirtualHost pointing to `c:\Users\BIONIC COMPUTER\OneDrive\Desktop\SecureGate`.
2. **Start Apache and MySQL** in the **XAMPP Control Panel**.
3. **Verify Configuration** (`config/config.php`):
   - Defaults connect to `127.0.0.1:3306`, database `securegate`, user `root`, empty password (standard local XAMPP).
   - To customize without modifying tracked files, copy `config/config.example.php` to `config/config.local.php` or set environment variables (`SECUREGATE_DB_HOST`, `SECUREGATE_DB_NAME`, `SECUREGATE_DB_USER`, `SECUREGATE_DB_PASS`, `SECUREGATE_APP_KEY`).
   - An untracked local encryption key (`config/.app.key`) is generated automatically on first run if `SECUREGATE_APP_KEY` is not set.
4. **Initialize Database Schema, Demo Accounts & Encrypted MFA Secrets**:
   Open PowerShell / Command Prompt in the project root and run:
   ```powershell
   C:\xampp\php\php.exe database/setup.php
   ```
   This applies `database/schema.sql` and `database/seed.sql`, hashes all demonstration passwords with `password_hash()` (Argon2id/Bcrypt), encrypts TOTP secrets using AES-256-GCM, and prints the generated TOTP Base32 secrets and sample recovery codes in the terminal.

---

## Running Automated Security Tests

Run the full CLI verification suite (Phase 2 Auth/MFA + Phase 4 RBAC, ABAC, DAC, MAC, and Combined 8-Step Engine):

```powershell
C:\xampp\php\php.exe tests/run_all.php
```

You can also run individual test suites independently:
- `C:\xampp\php\php.exe tests/test_auth_mfa.php`
- `C:\xampp\php\php.exe tests/test_rbac.php`
- `C:\xampp\php\php.exe tests/test_abac.php`
- `C:\xampp\php\php.exe tests/test_dac.php`
- `C:\xampp\php\php.exe tests/test_mac.php`
- `C:\xampp\php\php.exe tests/test_authz_combined.php`

---

## Executing the Web Application

1. Open your browser to: `http://localhost/SecureGate/public/` (if placed in `htdocs/SecureGate`).
2. Sign in using one of the demonstration accounts below (default local password printed by `setup.php`, default `SecureGate#2026`).
3. For MFA-enabled accounts (`superadmin`, `secadmin`, `mgr_ops`, `researcher1`), either:
   - Scan/enter the Base32 TOTP secret printed by `database/setup.php` into Google Authenticator / Microsoft Authenticator, **or**
   - Enter one of the single-use recovery codes printed by `setup.php` (check *"Use a single-use recovery code"*), **or**
   - Sign in as `researcher2` / `employee1` / `guest1` (MFA disabled initially) and enroll your own authenticator app via **MFA & Account Security** (`security_settings.php`).
4. Visit **Scenario Test Lab** (`public/test_scenarios.php`) to execute Scenarios 1–10 live and inspect the **Audit Logs** dashboard (`public/audit_logs.php`).

---

## Demonstration Accounts

| Username | Role | Department | MAC Clearance | Initial MFA |
| :--- | :--- | :--- | :--- | :--- |
| `superadmin` | Super Administrator | Security | Top Secret (L5) | Enabled & Required |
| `secadmin` | Security Administrator | Security | Secret (L4) | Enabled & Required |
| `mgr_ops` | Manager | Operations | Confidential (L3) | Enabled |
| `researcher1` | Researcher | Research | Secret (L4) | Enabled |
| `researcher2` | Researcher | Research | Confidential (L3) | Disabled |
| `employee1` | Employee | Engineering | Internal (L2) | Disabled |
| `guest1` | Guest | External | Public (L1) | Disabled |

---

## Security Limitations (Educational vs. Production)

SecureGate is built as an **educational cybersecurity platform** and is **not** intended for direct production deployment without additional hardening:

1. **Local HTTP vs. Mandatory TLS**: XAMPP defaults to plain HTTP (`enforce_https = false`). Production deployments must enforce HTTPS/TLS 1.3 and enable HSTS (`enforce_https = true`) and secure cookies.
2. **Simulated Environment Context**: The login posture selector (`device_trusted`, `network_type`) demonstrates ABAC environmental attributes academically. In production, device trust and network zone must be attested cryptographically (e.g., mTLS client certificates, MDM/EDR posture assertions, and trusted reverse-proxy CIDR verification).
3. **No Out-of-Band Email Delivery**: Password reset tokens are displayed in local educational mode when `env === 'local'` because XAMPP does not include a production SMTP relay. Production deployments must deliver reset tokens strictly via authenticated TLS email and never echo tokens in HTTP responses.
4. **Key Management**: `config/.app.key` stores the symmetric encryption key on the local filesystem. Production systems should store master keys in a Hardware Security Module (HSM) or cloud KMS.
5. **Audit Log Immutability**: Audit records reside in the primary MySQL database. Production SIEM architectures forward append-only logs off-host to prevent tampering by a compromised database host.
