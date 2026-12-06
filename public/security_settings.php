<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;
use SecureGate\Helpers\QrCode;

$user = sg_require_auth();
$c = sg_container();
$userId = (int) $user['id'];
$recoveryPlainOnce = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $op = (string) ($_POST['op'] ?? '');

        if ($op === 'begin_mfa') {
            $c->auth->beginMfaEnrollment($userId);
            sg_set_flash('info', 'Scan the QR code below with Google Authenticator or Microsoft Authenticator and enter the 6-digit code to activate MFA.');
            sg_redirect('security_settings.php');
        } elseif ($op === 'confirm_mfa') {
            $recoveryPlainOnce = $c->auth->confirmMfaEnrollment($userId, (string) ($_POST['totp_code'] ?? ''));
            $user = sg_load_user_profile($userId);
            sg_set_flash('success', 'TOTP MFA is now enabled! Save your recovery codes shown below.');
        } elseif ($op === 'reset_own_mfa') {
            $c->auth->resetMfa($userId, $userId);
            sg_set_flash('warning', 'MFA has been reset/disabled for your account.');
            sg_redirect('security_settings.php');
        } elseif ($op === 'change_password') {
            $newPass = (string) ($_POST['new_password'] ?? '');
            if ($newPass !== (string) ($_POST['confirm_password'] ?? '')) {
                throw new \SecureGate\Core\ValidationException('New password confirmation does not match.');
            }
            $c->auth->changePassword($userId, (string) ($_POST['current_password'] ?? ''), $newPass);
            sg_set_flash('success', 'Password changed and other active sessions revoked.');
            sg_redirect('security_settings.php');
        } elseif ($op === 'revoke_other_sessions') {
            $c->session->revokeUserSessions($userId, $c->session->getSessionIdHash());
            $c->audit->log('sessions_revoked', 'auth', 'revoke_sessions', 'INFO', $userId, $user['username'], null, 'User revoked all other active sessions.');
            sg_set_flash('info', 'All other active sessions have been terminated.');
            sg_redirect('security_settings.php');
        }
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('security_settings.php');
    }
}

$pendingSecret = (string) $c->session->get('pending_mfa_secret', '');
$qrSvg = '';
$otpUri = '';
if ($pendingSecret !== '') {
    $otpUri = $c->totp->getOtpAuthUri((string) $user['email'], $pendingSecret);
    $qrSvg = QrCode::toSvg($otpUri, 4, 4);
}

$unusedRecoveryCount = (int) ($c->db->fetchOne('SELECT COUNT(*) AS c FROM recovery_codes WHERE user_id = ? AND is_used = 0', [$userId])['c'] ?? 0);
$activeSessions = $c->db->fetchAll(
    'SELECT id, ip_address, user_agent, device_trusted, network_type, mfa_verified, last_activity_at, expires_at
     FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP() ORDER BY id DESC',
    [$userId]
);

sg_render_header('MFA & Account Security', 'security', $user);
?>

<?php if ($recoveryPlainOnce !== null): ?>
    <div class="alert alert-warning">
        <h6 class="fw-bold"><i class="bi bi-key-fill me-1"></i>Save Your Single-Use MFA Recovery Codes (Shown Once)</h6>
        <p class="small mb-2">These codes are hashed with Argon2id/Bcrypt in the database and cannot be viewed again:</p>
        <div class="row g-2 sg-mono small">
            <?php foreach ($recoveryPlainOnce as $rc): ?>
                <div class="col-6 col-md-3"><span class="badge bg-dark border border-warning p-2 w-100"><?= Validator::e($rc) ?></span></div>
            <?php endforeach; ?>
        </div>
    </div>
<?php endif; ?>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="sg-card h-100">
            <div class="sg-card-header">
                <span><i class="bi bi-phone-vibrate text-info me-2"></i>Multi-Factor Authentication (RFC 6238 TOTP)</span>
                <span class="badge bg-<?= !empty($user['mfa_enabled']) ? 'success' : 'warning' ?>">
                    <?= !empty($user['mfa_enabled']) ? 'Enabled' : 'Disabled' ?>
                </span>
            </div>
            <div class="sg-card-body">
                <?php if (!empty($user['mfa_enabled'])): ?>
                    <p class="small text-secondary">
                        TOTP MFA is active and encrypted at rest (AES-256-GCM). Remaining unused recovery codes: <strong><?= $unusedRecoveryCount ?></strong>.
                    </p>
                    <?php if (empty($user['mfa_required']) && !$c->auth->isMfaMandatoryForUser($userId)): ?>
                        <form method="post" action="security_settings.php">
                            <?= Csrf::field($c->session) ?>
                            <input type="hidden" name="op" value="reset_own_mfa">
                            <button type="submit" class="btn btn-outline-danger btn-sm" data-confirm="Disable and reset your TOTP MFA configuration?">
                                Reset / Disable MFA
                            </button>
                        </form>
                    <?php else: ?>
                        <div class="alert alert-info small mb-0">MFA is mandatory for your role. Contact a Super Administrator if you lose your authenticator device.</div>
                    <?php endif; ?>
                <?php elseif ($pendingSecret !== ''): ?>
                    <div class="text-center mb-3">
                        <div class="sg-qr-box mb-2"><?= $qrSvg ?></div>
                        <div class="small text-secondary">Manual Entry Key (Base32): <code class="text-info"><?= Validator::e($pendingSecret) ?></code></div>
                    </div>
                    <p class="small text-secondary">If the code is rejected, remove the old SecureGate entry, generate a new QR code, scan it, then submit a fresh 6-digit code before it changes.</p>
                    <form method="post" action="security_settings.php">
                        <?= Csrf::field($c->session) ?>
                        <input type="hidden" name="op" value="confirm_mfa">
                        <div class="mb-3">
                            <label class="form-label small">Enter 6-Digit Code from Authenticator App</label>
                            <input type="text" name="totp_code" class="form-control text-center sg-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required placeholder="123456">
                        </div>
                        <button type="submit" class="btn btn-success w-100 fw-semibold">Confirm &amp; Activate MFA</button>
                    </form>
                    <form method="post" action="security_settings.php" class="mt-2">
                        <?= Csrf::field($c->session) ?>
                        <input type="hidden" name="op" value="begin_mfa">
                        <button type="submit" class="btn btn-outline-secondary btn-sm">Generate a new QR code</button>
                    </form>
                <?php else: ?>
                    <p class="small text-secondary">Protect your account and unlock Confidential/Secret/Top-Secret policy access by enrolling a TOTP authenticator app (Google Authenticator, Microsoft Authenticator, or Authy).</p>
                    <form method="post" action="security_settings.php">
                        <?= Csrf::field($c->session) ?>
                        <input type="hidden" name="op" value="begin_mfa">
                        <button type="submit" class="btn btn-info text-dark fw-semibold">Begin MFA Enrollment</button>
                    </form>
                <?php endif; ?>
            </div>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="sg-card mb-4">
            <div class="sg-card-header"><span><i class="bi bi-lock text-info me-2"></i>Change Password</span></div>
            <div class="sg-card-body">
                <form method="post" action="security_settings.php">
                    <?= Csrf::field($c->session) ?>
                    <input type="hidden" name="op" value="change_password">
                    <div class="mb-2">
                        <label class="form-label small">Current Password</label>
                        <input type="password" name="current_password" class="form-control form-control-sm" required>
                    </div>
                    <div class="mb-2">
                        <label class="form-label small">New Password (10+ chars, mixed case, digit, symbol)</label>
                        <input type="password" name="new_password" class="form-control form-control-sm" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Confirm New Password</label>
                        <input type="password" name="confirm_password" class="form-control form-control-sm" required>
                    </div>
                    <button type="submit" class="btn btn-outline-info btn-sm">Update Password</button>
                </form>
            </div>
        </div>

        <div class="sg-card">
            <div class="sg-card-header">
                <span><i class="bi bi-pc-display text-info me-2"></i>Active Sessions</span>
                <form method="post" action="security_settings.php" class="d-inline">
                    <?= Csrf::field($c->session) ?>
                    <input type="hidden" name="op" value="revoke_other_sessions">
                    <button type="submit" class="btn btn-outline-warning btn-sm">Revoke Other Sessions</button>
                </form>
            </div>
            <div class="sg-card-body p-0">
                <table class="table table-sm small mb-0">
                    <thead><tr><th>IP</th><th>Posture</th><th>MFA</th><th>Last Active (UTC)</th></tr></thead>
                    <tbody>
                        <?php foreach ($activeSessions as $s): ?>
                            <tr>
                                <td><code><?= Validator::e($s['ip_address']) ?></code></td>
                                <td><?= $s['device_trusted'] ? 'Trusted' : 'Untrusted' ?> · <?= Validator::e($s['network_type']) ?></td>
                                <td><?= $s['mfa_verified'] ? '<span class="text-success">Yes</span>' : '<span class="text-warning">No</span>' ?></td>
                                <td class="text-secondary"><?= Validator::e($s['last_activity_at']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
