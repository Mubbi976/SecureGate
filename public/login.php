<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$c = sg_container();
if ($c->session->isAuthenticated()) {
    sg_redirect('dashboard.php');
}

$error = null;
$allowRegister = $c->auth->getSystemSetting('allow_self_registration', '0') === '1';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $identifier = (string) ($_POST['identifier'] ?? '');
        $password = (string) ($_POST['password'] ?? '');
        $deviceTrusted = ($_POST['device_trusted'] ?? '1') === '1';
        $networkType = (string) ($_POST['network_type'] ?? 'corporate');

        $result = $c->auth->login($identifier, $password, [
            'device_trusted' => $deviceTrusted,
            'network_type'   => $networkType,
        ]);

        if ($result['status'] === 'mfa_required') {
            sg_redirect('mfa_verify.php');
        }
        if ($result['status'] === 'mfa_enroll_required') {
            sg_set_flash('warning', 'Your role requires Multi-Factor Authentication. Please complete TOTP enrollment before accessing protected modules.');
            sg_redirect('security_settings.php?enroll_required=1');
        }
        sg_redirect('dashboard.php');
    } catch (\Throwable $e) {
        $error = sg_safe_error_message($e);
    }
}
$flash = sg_pop_flash();
?>
<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
</head>
<body class="sg-body">
<div class="sg-auth-wrapper">
    <div class="container" style="max-width: 520px;">
        <div class="sg-card p-4 p-md-5">
            <div class="text-center mb-4">
                <div class="d-inline-flex align-items-center justify-content-center rounded-circle bg-info-subtle text-info mb-3" style="width:56px;height:56px;">
                    <i class="bi bi-shield-lock-fill fs-3"></i>
                </div>
                <h1 class="h4 fw-bold mb-1">SecureGate Access Portal</h1>
                <p class="text-secondary small mb-0">Multi-Layer Authentication &amp; Zero-Trust Policy Gateway</p>
            </div>

            <?php if ($flash !== null): ?>
                <div class="alert alert-<?= Validator::e($flash['type']) ?> small"><?= Validator::e($flash['message']) ?></div>
            <?php endif; ?>
            <?php if ($error !== null): ?>
                <div class="alert alert-danger small"><i class="bi bi-exclamation-octagon me-1"></i><?= Validator::e($error) ?></div>
            <?php endif; ?>

            <form method="post" action="login.php" autocomplete="off">
                <?= Csrf::field($c->session) ?>
                <div class="mb-3">
                    <label for="identifier" class="form-label small fw-semibold">Username or Email</label>
                    <input type="text" class="form-control" id="identifier" name="identifier" required autofocus
                           value="<?= Validator::e($_POST['identifier'] ?? '') ?>" placeholder="e.g. researcher1 or alice.chen@securegate.local">
                </div>
                <div class="mb-3">
                    <label for="password" class="form-label small fw-semibold">Password</label>
                    <input type="password" class="form-control" id="password" name="password" required placeholder="Enter your password">
                </div>

                <div class="border border-secondary-subtle rounded p-3 mb-3 bg-dark-subtle">
                    <div class="small fw-semibold text-info mb-2"><i class="bi bi-cpu me-1"></i>Session Environment Context (ABAC Demo)</div>
                    <div class="row g-2">
                        <div class="col-6">
                            <label for="device_trusted" class="form-label small text-secondary mb-1">Device Posture</label>
                            <select class="form-select form-select-sm" id="device_trusted" name="device_trusted">
                                <option value="1" selected>Trusted Managed Device</option>
                                <option value="0">Untrusted / BYOD Device</option>
                            </select>
                        </div>
                        <div class="col-6">
                            <label for="network_type" class="form-label small text-secondary mb-1">Network Zone</label>
                            <select class="form-select form-select-sm" id="network_type" name="network_type">
                                <option value="corporate" selected>Corporate LAN</option>
                                <option value="vpn">Enterprise VPN</option>
                                <option value="external">External Public Net</option>
                            </select>
                        </div>
                    </div>
                </div>

                <button type="submit" class="btn btn-info w-100 fw-semibold text-dark">
                    <i class="bi bi-box-arrow-in-right me-1"></i> Authenticate
                </button>
            </form>

            <div class="d-flex justify-content-between align-items-center mt-3 small">
                <a href="forgot_password.php" class="text-info text-decoration-none">Forgot password?</a>
                <?php if ($allowRegister): ?>
                    <a href="register.php" class="text-info text-decoration-none">Register new account</a>
                <?php else: ?>
                    <span class="text-secondary">Self-registration disabled</span>
                <?php endif; ?>
            </div>

            <hr class="border-secondary-subtle my-4">
            <details class="small">
                <summary class="text-secondary fw-semibold" style="cursor:pointer;">Demonstration Accounts Reference (Academic Lab)</summary>
                <div class="mt-2 table-responsive">
                    <table class="table table-sm table-bordered mb-1 small">
                        <thead><tr><th>Username</th><th>Role</th><th>Dept / Clearance</th><th>MFA</th></tr></thead>
                        <tbody>
                            <tr><td><code>superadmin</code></td><td>Super Admin</td><td>Security / Top Secret</td><td>Enabled</td></tr>
                            <tr><td><code>secadmin</code></td><td>Security Admin</td><td>Security / Secret</td><td>Enabled</td></tr>
                            <tr><td><code>mgr_ops</code></td><td>Manager</td><td>Operations / Confidential</td><td>Enabled</td></tr>
                            <tr><td><code>researcher1</code></td><td>Researcher</td><td>Research / Secret</td><td>Enabled</td></tr>
                            <tr><td><code>researcher2</code></td><td>Researcher</td><td>Research / Confidential</td><td>Disabled</td></tr>
                            <tr><td><code>employee1</code></td><td>Employee</td><td>Engineering / Internal</td><td>Disabled</td></tr>
                            <tr><td><code>guest1</code></td><td>Guest</td><td>External / Public</td><td>Disabled</td></tr>
                        </tbody>
                    </table>
                    <div class="text-secondary">Default demo password &amp; TOTP secrets are printed when running <code>php database/setup.php</code>.</div>
                </div>
            </details>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
