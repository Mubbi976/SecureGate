<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$c = sg_container();
if ($c->session->isAuthenticated()) {
    sg_redirect('dashboard.php');
}
if (!$c->session->isMfaPending() || $c->session->get('auth_stage') !== 'mfa_pending') {
    sg_redirect('login.php');
}

$userId = (int) $c->session->getUserId();
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $code = (string) ($_POST['code'] ?? '');
        $useRecovery = !empty($_POST['use_recovery']);
        if ($c->auth->verifyMfa($userId, $code, $useRecovery)) {
            sg_set_flash('success', 'Multi-Factor Authentication verified.');
            sg_redirect('dashboard.php');
        } else {
            $error = 'Invalid verification or recovery code. Please try again.';
        }
    } catch (\Throwable $e) {
        $error = sg_safe_error_message($e);
    }
}
?>
<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MFA Verification — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
</head>
<body class="sg-body">
<div class="sg-auth-wrapper">
    <div class="container" style="max-width: 440px;">
        <div class="sg-card p-4">
            <div class="text-center mb-3">
                <i class="bi bi-phone-vibrate text-info fs-2"></i>
                <h1 class="h4 fw-bold mt-2 mb-1">Two-Factor Verification</h1>
                <p class="text-secondary small mb-0">Enter the 6-digit TOTP code from your authenticator app or a single-use recovery code.</p>
            </div>

            <?php if ($error !== null): ?>
                <div class="alert alert-danger small"><?= Validator::e($error) ?></div>
            <?php endif; ?>

            <form method="post" action="mfa_verify.php" autocomplete="off">
                <?= Csrf::field($c->session) ?>
                <div class="mb-3">
                    <label for="code" class="form-label small fw-semibold">Verification Code</label>
                    <input type="text" class="form-control form-control-lg text-center sg-mono" id="code" name="code"
                           required autofocus placeholder="123456 or ABCD-1234">
                </div>
                <div class="form-check mb-3 small">
                    <input class="form-check-input" type="checkbox" id="use_recovery" name="use_recovery" value="1">
                    <label class="form-check-label text-secondary" for="use_recovery">Use a single-use recovery code instead of TOTP</label>
                </div>
                <button type="submit" class="btn btn-info w-100 fw-semibold text-dark">Verify Identity</button>
            </form>

            <form method="post" action="logout.php" class="mt-3 text-center">
                <?= Csrf::field($c->session) ?>
                <button type="submit" class="btn btn-link btn-sm text-secondary text-decoration-none">Cancel &amp; Sign Out</button>
            </form>
        </div>
    </div>
</div>
</body>
</html>
