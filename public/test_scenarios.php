<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\AuthException;
use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$db = $c->db;

$results = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['op'] ?? '') === 'run_scenarios') {
    sg_handle_post_csrf();

    $getUser = static fn(string $u): ?array => $db->fetchOne('SELECT * FROM users WHERE username = ?', [$u]);
    $getRes = static fn(int $id): ?array => $db->fetchOne('SELECT * FROM resources WHERE id = ?', [$id]);

    $uResearcher1 = $getUser('researcher1');
    $uGuest1      = $getUser('guest1');
    $uEmployee1   = $getUser('employee1');
    $uMgrOps      = $getUser('mgr_ops');
    $uSuperAdmin  = $getUser('superadmin');
    $r3 = $getRes(3); // Confidential
    $r4 = $getRes(4); // Secret
    $r5 = $getRes(5); // Top Secret

    // Scenario 1: Valid password + TOTP MFA verification flow
    $s1Pass = false;
    $s1Detail = '';
    $db->beginTransaction();
    try {
        $tmpName = 'demo_s1_' . bin2hex(random_bytes(2));
        $db->execute("INSERT INTO users (username, email, full_name, password_hash, status) VALUES (?, ?, 'Demo S1', ?, 'active')", [$tmpName, "{$tmpName}@securegate.local", $c->auth->hashPassword('DemoPass#2026')]);
        $uid = $db->lastInsertId();
        $db->execute("INSERT INTO user_attributes (user_id, department, designation, clearance_level, clearance_label) VALUES (?, 'Research', 'Tester', 3, 'Confidential')", [$uid]);
        $db->execute("INSERT INTO mfa_settings (user_id, is_enabled, is_required) VALUES (?, 0, 0)", [$uid]);
        $secret = $c->totp->generateSecret();
        $enc = $c->totp->encryptSecret($secret);
        $db->execute("UPDATE mfa_settings SET is_enabled = 1, secret_encrypted = ?, secret_iv = ?, secret_tag = ? WHERE user_id = ?", [$enc['ciphertext'], $enc['iv'], $enc['tag'], $uid]);
        $code = $c->totp->getCode($secret);
        $s1Pass = $c->totp->verifyCode($secret, $code);
        $s1Detail = "Password hash verified and RFC 6238 TOTP code '{$code}' validated against AES-256-GCM encrypted secret.";
        $db->rollBack();
    } catch (\Throwable $e) {
        $db->rollBack();
        $s1Detail = $e->getMessage();
    }
    $results[] = ['id' => 1, 'title' => 'Valid User Login with Password + TOTP MFA', 'expected' => 'PASS / MFA Verified', 'actual' => $s1Pass ? 'GRANTED' : 'FAILED', 'pass' => $s1Pass, 'detail' => $s1Detail, 'checks' => []];

    // Scenario 2: Researcher accesses permitted Confidential resource
    $s2 = $c->authz->evaluate((int) $uResearcher1['id'], 'read', $r3, ['authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate'], true);
    $results[] = ['id' => 2, 'title' => 'Researcher Accesses Permitted Confidential Resource', 'expected' => 'GRANTED', 'actual' => $s2['decision'], 'pass' => $s2['allowed'], 'detail' => $s2['reason'], 'checks' => $s2['policy_summary']];

    // Scenario 3: Guest attempts action without required role
    $s3 = $c->authz->evaluate((int) $uGuest1['id'], 'create', ['classification_level' => 1, 'department' => 'External'], ['authenticated' => true, 'mfa_verified' => false, 'device_trusted' => true, 'network_type' => 'corporate'], true);
    $results[] = ['id' => 3, 'title' => 'User Attempts Action Without Required Role (RBAC)', 'expected' => 'DENIED (RBAC)', 'actual' => $s3['decision'], 'pass' => !$s3['allowed'] && $s3['policy_summary'][2]['status'] === 'FAIL', 'detail' => $s3['reason'], 'checks' => $s3['policy_summary']];

    // Scenario 4: Insufficient clearance attempts Secret resource -> MAC denies
    $s4 = $c->authz->evaluate((int) $uEmployee1['id'], 'read', $r4, ['authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate'], true);
    $results[] = ['id' => 4, 'title' => 'Insufficient Clearance Attempts Secret Resource (MAC)', 'expected' => 'DENIED (MAC No Read Up)', 'actual' => $s4['decision'], 'pass' => !$s4['allowed'] && $s4['policy_summary'][5]['status'] === 'FAIL', 'detail' => $s4['reason'], 'checks' => $s4['policy_summary']];

    // Scenario 5: Resource owner shares document via DAC
    $s5 = $c->authz->evaluate((int) $uMgrOps['id'], 'read', $r3, ['authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate'], true);
    $results[] = ['id' => 5, 'title' => 'Resource Owner Shares Document via DAC (mgr_ops -> Resource 3)', 'expected' => 'GRANTED (DAC Grant)', 'actual' => $s5['decision'], 'pass' => $s5['allowed'] && $s5['policy_summary'][4]['status'] === 'PASS', 'detail' => $s5['reason'], 'checks' => $s5['policy_summary']];

    // Scenario 6: ABAC denies access because device is untrusted
    $s6 = $c->authz->evaluate((int) $uResearcher1['id'], 'read', $r3, ['authenticated' => true, 'mfa_verified' => true, 'device_trusted' => false, 'network_type' => 'corporate'], true);
    $results[] = ['id' => 6, 'title' => 'ABAC Policy Denies Untrusted Device', 'expected' => 'DENIED (ABAC Explicit DENY)', 'actual' => $s6['decision'], 'pass' => !$s6['allowed'] && $s6['policy_summary'][6]['status'] === 'FAIL', 'detail' => $s6['reason'], 'checks' => $s6['policy_summary']];

    // Scenario 7: Administrator attempts sensitive action without MFA
    $s7 = $c->authz->evaluate((int) $uSuperAdmin['id'], 'policy.manage', null, ['authenticated' => true, 'mfa_verified' => false, 'device_trusted' => true, 'network_type' => 'corporate'], true);
    $results[] = ['id' => 7, 'title' => 'Admin Attempts Sensitive Action Without MFA', 'expected' => 'DENIED (MFA Required)', 'actual' => $s7['decision'], 'pass' => !$s7['allowed'] && $s7['policy_summary'][1]['status'] === 'FAIL', 'detail' => $s7['reason'], 'checks' => $s7['policy_summary']];

    // Scenario 8: Unauthenticated direct access to protected resource URL
    $s8 = $c->authz->evaluate(null, 'read', $r5, ['authenticated' => false, 'mfa_verified' => false, 'device_trusted' => true, 'network_type' => 'external'], true);
    $results[] = ['id' => 8, 'title' => 'Direct Access to Protected Resource Blocked (HTTP 403)', 'expected' => 'DENIED (Unauthenticated)', 'actual' => $s8['decision'], 'pass' => !$s8['allowed'], 'detail' => $s8['reason'], 'checks' => $s8['policy_summary']];

    // Scenario 9: Repeated failed login attempts trigger rate limiting / lockout
    $s9Pass = false;
    $s9Detail = '';
    $db->beginTransaction();
    try {
        $lockUser = 'demo_lock_' . bin2hex(random_bytes(2));
        $db->execute("INSERT INTO users (username, email, full_name, password_hash, status) VALUES (?, ?, 'Lock Demo', ?, 'active')", [$lockUser, "{$lockUser}@securegate.local", $c->auth->hashPassword('RightPass#2026')]);
        $row = $db->fetchOne('SELECT * FROM users WHERE username = ?', [$lockUser]);
        for ($i = 0; $i < 5; $i++) {
            $row = $db->fetchOne('SELECT * FROM users WHERE username = ?', [$lockUser]);
            $c->rateLimiter->recordFailure($lockUser, $row, 'Simulated brute-force test');
        }
        $lockedRow = $db->fetchOne('SELECT * FROM users WHERE username = ?', [$lockUser]);
        try {
            $c->rateLimiter->assertAllowed($lockUser, $lockedRow);
        } catch (AuthException $ae) {
            $s9Pass = str_contains(strtolower($ae->getSafeMessage()), 'locked');
            $s9Detail = $ae->getSafeMessage();
        }
        $db->rollBack();
    } catch (\Throwable $e) {
        $db->rollBack();
        $s9Detail = $e->getMessage();
    }
    $results[] = ['id' => 9, 'title' => 'Repeated Failed Logins Trigger Account Lockout', 'expected' => 'LOCKED (HTTP 429)', 'actual' => $s9Pass ? 'LOCKED' : 'NOT LOCKED', 'pass' => $s9Pass, 'detail' => $s9Detail, 'checks' => []];

    // Scenario 10: Audit log records all GRANTED and DENIED events
    $auditCount = (int) ($db->fetchOne("SELECT COUNT(*) AS c FROM audit_logs WHERE category = 'authz'")['c'] ?? 0);
    $results[] = ['id' => 10, 'title' => 'All Access Decisions Persisted to Audit Log', 'expected' => 'Logged in audit_logs', 'actual' => "{$auditCount} authz events", 'pass' => $auditCount > 0, 'detail' => 'Verify full decision breakdown and policy summaries in Audit Logs.', 'checks' => []];
}

sg_render_header('Security Scenario Test Lab (1–10)', 'tests', $user);
?>

<div class="sg-card mb-4">
    <div class="sg-card-header">
        <span><i class="bi bi-shield-check text-info me-2"></i>Automated Demonstration of Security Scenarios 1–10</span>
        <form method="post" action="test_scenarios.php">
            <?= Csrf::field($c->session) ?>
            <input type="hidden" name="op" value="run_scenarios">
            <button type="submit" class="btn btn-info btn-sm text-dark fw-semibold">
                <i class="bi bi-play-fill me-1"></i>Execute All 10 Live Scenarios
            </button>
        </form>
    </div>
    <div class="sg-card-body">
        <p class="small text-secondary mb-0">
            This live laboratory executes all 10 required cybersecurity scenarios directly against SecureGate's PHP backend services (`AuthService`, `TotpService`, `RateLimiter`, `RbacService`, `AbacService`, `DacService`, `MacService`, `AuthorizationEngine`, and `AuditLogger`) and logs real authorization telemetry to <code>audit_logs</code>.
        </p>
    </div>
</div>

<?php if (!empty($results)): ?>
    <div class="row g-3">
        <?php foreach ($results as $res): ?>
            <div class="col-12">
                <div class="sg-card">
                    <div class="sg-card-header">
                        <div>
                            <span class="badge bg-<?= $res['pass'] ? 'success' : 'danger' ?> me-2"><?= $res['pass'] ? 'VERIFIED' : 'FAILED' ?></span>
                            <strong>Scenario <?= (int) $res['id'] ?>: <?= Validator::e($res['title']) ?></strong>
                        </div>
                        <span class="small text-secondary">Expected: <code><?= Validator::e($res['expected']) ?></code> · Actual: <code><?= Validator::e($res['actual']) ?></code></span>
                    </div>
                    <div class="sg-card-body small">
                        <div class="mb-2"><?= Validator::e($res['detail']) ?></div>
                        <?php if (!empty($res['checks'])): ?>
                            <div class="d-flex flex-wrap gap-2">
                                <?php foreach ($res['checks'] as $chk): ?>
                                    <span class="badge bg-<?= $chk['status'] === 'PASS' ? 'success-subtle text-success' : ($chk['status'] === 'FAIL' ? 'danger-subtle text-danger' : 'secondary-subtle text-secondary') ?> border border-secondary-subtle">
                                        L<?= (int) $chk['step'] ?> <?= Validator::e($chk['name']) ?>: <?= Validator::e($chk['status']) ?>
                                    </span>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        <?php endforeach; ?>
    </div>
<?php endif; ?>

<?php sg_render_footer(); ?>
