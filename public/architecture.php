<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Validator;

$user = sg_require_auth();
sg_render_header('Defense-in-Depth Architecture', 'architecture', $user);

$layers = [
    [
        'num'   => 1,
        'title' => 'Layer 1: Network & Application Entry Security',
        'color' => '#38bdf8',
        'items' => [
            'Apache .htaccess blocks direct HTTP access to config/, src/, database/, storage/, tests/, and docs/.',
            'SecurityHeaders applies Content-Security-Policy (no inline scripts), X-Frame-Options: DENY, X-Content-Type-Options: nosniff, and Referrer-Policy.',
            'Administrative endpoints enforce server-side RBAC + ABAC + MFA checks before rendering or processing mutations.',
        ],
    ],
    [
        'num'   => 2,
        'title' => 'Layer 2: Multi-Factor Authentication & Brute-Force Defense',
        'color' => '#60a5fa',
        'items' => [
            'Primary authentication verifies Argon2id (or Bcrypt cost 12) password hashes via password_verify().',
            'RateLimiter enforces progressive delays and temporary account lockout after repeated failed attempts.',
            'TotpService implements RFC 6238 TOTP (HMAC-SHA1, 30s window) with AES-256-GCM encrypted secrets at rest and hashed single-use recovery codes.',
        ],
    ],
    [
        'num'   => 3,
        'title' => 'Layer 3: Centralized Deny-by-Default Authorization Engine',
        'color' => '#a855f7',
        'items' => [
            'Combines RBAC (roles & permissions), ABAC (Subject, Resource, Action, Environment), DAC (ownership & ACLs), and MAC (No Read Up / No Write Down).',
            'Evaluates 8 mandatory checks on every protected request; any failure or missing rule defaults to DENIED.',
            'Explicit DENY policies override ALLOW policies; resource owners cannot bypass MAC classifications.',
        ],
    ],
    [
        'num'   => 4,
        'title' => 'Layer 4: Resource Protection & Anti-IDOR Mediation',
        'color' => '#f59e0b',
        'items' => [
            'Protected files are stored outside the public web root in storage/resources/ with randomized filenames.',
            'Every view or download routes through resource_view.php, which invokes AuthorizationEngine before streaming bytes.',
            'Direct URL access without valid session, clearance, role, or DAC permission returns HTTP 403.',
        ],
    ],
    [
        'num'   => 5,
        'title' => 'Layer 5: Session & Data Security',
        'color' => '#10b981',
        'items' => [
            'SessionManager uses HttpOnly, SameSite=Strict cookies, idle/absolute timeouts, session ID regeneration, and DB-tracked revocation.',
            'Csrf generates per-session cryptographic tokens verified with hash_equals() on every POST request.',
            'Database wrapper uses strict PDO prepared statements (emulation disabled) and Validator::e() escapes all HTML output.',
        ],
    ],
    [
        'num'   => 6,
        'title' => 'Layer 6: Continuous Monitoring & Security Auditing',
        'color' => '#ef4444',
        'items' => [
            'AuditLogger persists authentication events, MFA verifications, authorization decisions (with 8-step policy summary), and admin changes.',
            'Automated correlation raises security_alerts on brute-force thresholds, MFA failures, repeated denials, and privilege escalation attempts.',
            'Audit Dashboard visualizes telemetry via Chart.js backed by real MySQL queries.',
        ],
    ],
];
?>

<div class="sg-card mb-4">
    <div class="sg-card-header">
        <span><i class="bi bi-layers-half text-info me-2"></i>SecureGate 6-Layer Defense-in-Depth Architecture</span>
        <span class="badge bg-info-subtle text-info">Fail-Closed · Deny-by-Default</span>
    </div>
    <div class="sg-card-body">
        <p class="small text-secondary mb-4">
            Every request traverses six independent security layers. Compromise or misconfiguration of a single layer does not grant unauthorized access because downstream controls independently validate identity, posture, permissions, and classification.
        </p>

        <?php foreach ($layers as $layer): ?>
            <div class="sg-layer-box" style="border-left-color: <?= Validator::e($layer['color']) ?>;">
                <div class="fw-bold mb-2" style="color: <?= Validator::e($layer['color']) ?>;">
                    <?= Validator::e($layer['title']) ?>
                </div>
                <ul class="small text-light mb-0 ps-3">
                    <?php foreach ($layer['items'] as $item): ?>
                        <li class="mb-1"><?= Validator::e($item) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endforeach; ?>
    </div>
</div>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="sg-card h-100">
            <div class="sg-card-header"><span>8-Step Central Authorization Pipeline</span></div>
            <div class="sg-card-body small">
                <ol class="mb-0 ps-3">
                    <li class="mb-2"><strong>Authentication:</strong> Active user account &amp; non-revoked session verified.</li>
                    <li class="mb-2"><strong>MFA Verification:</strong> Enforced for admins, Confidential+ resources, and sensitive actions.</li>
                    <li class="mb-2"><strong>RBAC Check:</strong> User roles must grant the required action permission slug.</li>
                    <li class="mb-2"><strong>ABAC Evaluation:</strong> Subject, Resource, Action, and Environment conditions must match an active ALLOW policy.</li>
                    <li class="mb-2"><strong>DAC Ownership/ACL:</strong> Subject must be resource owner or hold a valid discretionary grant.</li>
                    <li class="mb-2"><strong>MAC Hierarchy:</strong> Enforces Bell-LaPadula No Read Up and No Write Down rules.</li>
                    <li class="mb-2"><strong>Explicit Deny Rules:</strong> Any matching DENY policy or resource lock immediately blocks access.</li>
                    <li><strong>Security Context:</strong> Validates employment status and session integrity before returning <code>GRANTED</code>.</li>
                </ol>
            </div>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="sg-card h-100">
            <div class="sg-card-header"><span>Access Control Model Responsibilities</span></div>
            <div class="sg-card-body p-0">
                <table class="table table-sm mb-0 small">
                    <thead><tr><th>Model</th><th>Primary Question Answered</th><th>Override Capability</th></tr></thead>
                    <tbody>
                        <tr><td><strong>RBAC</strong></td><td>What job function permissions does the user hold?</td><td>Cannot bypass ABAC, MAC, or DAC.</td></tr>
                        <tr><td><strong>ABAC</strong></td><td>Do attributes &amp; session posture permit this right now?</td><td>Explicit DENY overrides all ALLOWs.</td></tr>
                        <tr><td><strong>DAC</strong></td><td>Did the resource owner share this item with the user?</td><td>Cannot bypass MAC or ABAC DENY.</td></tr>
                        <tr><td><strong>MAC</strong></td><td>Does user clearance dominate resource classification?</td><td>Enforced centrally; owners cannot lower it.</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
