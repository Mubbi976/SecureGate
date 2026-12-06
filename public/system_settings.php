<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$actorId = (int) $user['id'];

if (!sg_has_perm($user, 'system.settings')) {
    http_response_code(403);
    sg_set_flash('danger', 'RBAC Denied: Only Super Administrators can access System Settings.');
    sg_redirect('dashboard.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $c->authz->authorizeOrFail($actorId, 'system.settings');

        $updates = [
            'allow_self_registration'   => !empty($_POST['allow_self_registration']) ? '1' : '0',
            'require_mfa_for_admins'    => !empty($_POST['require_mfa_for_admins']) ? '1' : '0',
            'require_mfa_for_sensitive' => !empty($_POST['require_mfa_for_sensitive']) ? '1' : '0',
            'max_failed_attempts'       => (string) Validator::validateIntRange($_POST['max_failed_attempts'] ?? 5, 3, 20, 'max failed attempts'),
            'lockout_seconds'           => (string) Validator::validateIntRange($_POST['lockout_seconds'] ?? 300, 30, 86400, 'lockout seconds'),
            'session_idle_timeout'      => (string) Validator::validateIntRange($_POST['session_idle_timeout'] ?? 1800, 120, 28800, 'session timeout'),
        ];

        foreach ($updates as $k => $v) {
            $c->db->execute(
                'INSERT INTO system_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?)
                 ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_by = VALUES(updated_by)',
                [$k, $v, $actorId]
            );
        }

        $c->audit->log('system_settings_updated', 'admin', 'system.settings', 'GRANTED', $actorId, $user['username'], null, 'Updated global authentication, MFA, and lockout policies.', null, 'high');
        sg_set_flash('success', 'System security settings updated.');
        sg_redirect('system_settings.php');
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('system_settings.php');
    }
}

$rows = $c->db->fetchAll('SELECT * FROM system_settings');
$settings = [];
foreach ($rows as $row) {
    $settings[$row['setting_key']] = $row['setting_value'];
}

sg_render_header('System Security Settings', 'settings', $user);
?>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="sg-card">
            <div class="sg-card-header"><span><i class="bi bi-gear text-info me-2"></i>Global Authentication &amp; MFA Controls</span></div>
            <div class="sg-card-body">
                <form method="post" action="system_settings.php">
                    <?= Csrf::field($c->session) ?>
                    <div class="form-check form-switch mb-3">
                        <input class="form-check-input" type="checkbox" id="allowReg" name="allow_self_registration" value="1"
                               <?= ($settings['allow_self_registration'] ?? '0') === '1' ? 'checked' : '' ?>>
                        <label class="form-check-label" for="allowReg">
                            <strong>Allow Self-Registration</strong>
                            <div class="small text-secondary">When enabled, new users can register on <code>register.php</code> with least-privilege Guest access.</div>
                        </label>
                    </div>

                    <div class="form-check form-switch mb-3">
                        <input class="form-check-input" type="checkbox" id="mfaAdmin" name="require_mfa_for_admins" value="1"
                               <?= ($settings['require_mfa_for_admins'] ?? '1') === '1' ? 'checked' : '' ?>>
                        <label class="form-check-label" for="mfaAdmin">
                            <strong>Require MFA for Administrator Accounts</strong>
                            <div class="small text-secondary">Forces Super/Security Administrators to verify TOTP MFA before admin operations.</div>
                        </label>
                    </div>

                    <div class="form-check form-switch mb-4">
                        <input class="form-check-input" type="checkbox" id="mfaSens" name="require_mfa_for_sensitive" value="1"
                               <?= ($settings['require_mfa_for_sensitive'] ?? '1') === '1' ? 'checked' : '' ?>>
                        <label class="form-check-label" for="mfaSens">
                            <strong>Require MFA for Confidential+ Resources</strong>
                            <div class="small text-secondary">Requires verified MFA session for Confidential (L3), Secret (L4), and Top Secret (L5) resources.</div>
                        </label>
                    </div>

                    <div class="row g-3 mb-4">
                        <div class="col-md-4">
                            <label class="form-label small">Max Failed Logins</label>
                            <input type="number" name="max_failed_attempts" class="form-control form-control-sm" min="3" max="20"
                                   value="<?= Validator::e($settings['max_failed_attempts'] ?? '5') ?>">
                        </div>
                        <div class="col-md-4">
                            <label class="form-label small">Lockout Duration (sec)</label>
                            <input type="number" name="lockout_seconds" class="form-control form-control-sm" min="30" max="86400"
                                   value="<?= Validator::e($settings['lockout_seconds'] ?? '300') ?>">
                        </div>
                        <div class="col-md-4">
                            <label class="form-label small">Session Idle Timeout (sec)</label>
                            <input type="number" name="session_idle_timeout" class="form-control form-control-sm" min="120" max="28800"
                                   value="<?= Validator::e($settings['session_idle_timeout'] ?? '1800') ?>">
                        </div>
                    </div>

                    <button type="submit" class="btn btn-info text-dark fw-semibold">Save Security Settings</button>
                </form>
            </div>
        </div>
    </div>
    <div class="col-lg-5">
        <div class="sg-card">
            <div class="sg-card-header"><span>Configuration Hardening Checklist</span></div>
            <div class="sg-card-body small text-secondary">
                <ul class="ps-3 mb-0">
                    <li class="mb-2">Database credentials are read from environment variables or untracked local overrides.</li>
                    <li class="mb-2">MFA TOTP secrets are encrypted with AES-256-GCM using the local <code>.app.key</code>.</li>
                    <li class="mb-2">Recovery codes and reset tokens are stored only as cryptographic hashes.</li>
                    <li class="mb-2"><code>config/</code>, <code>src/</code>, <code>database/</code>, and <code>storage/</code> deny direct HTTP access via <code>.htaccess</code>.</li>
                    <li>Modifying any setting requires MFA-verified <code>system.settings</code> authorization and writes a high-severity audit record.</li>
                </ul>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
