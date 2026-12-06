<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$c = sg_container();
if ($c->session->isAuthenticated()) {
    sg_redirect('dashboard.php');
}

$enabled = $c->auth->getSystemSetting('allow_self_registration', '0') === '1';
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $c->auth->register($_POST);
        sg_set_flash('success', 'Account created with least-privilege Guest access. You may now sign in.');
        sg_redirect('login.php');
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
    <title>Register — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
</head>
<body class="sg-body">
<div class="sg-auth-wrapper">
    <div class="container" style="max-width: 480px;">
        <div class="sg-card p-4">
            <h1 class="h4 fw-bold mb-2">Register Account</h1>
            <p class="text-secondary small mb-3">New accounts are provisioned with Least Privilege (Guest role, Public clearance).</p>

            <?php if (!$enabled): ?>
                <div class="alert alert-warning small">Self-registration is currently disabled by administrator policy.</div>
                <a href="login.php" class="btn btn-outline-info btn-sm">Return to Login</a>
            <?php else: ?>
                <?php if ($error !== null): ?>
                    <div class="alert alert-danger small"><?= Validator::e($error) ?></div>
                <?php endif; ?>
                <form method="post" action="register.php">
                    <?= Csrf::field($c->session) ?>
                    <div class="mb-3">
                        <label class="form-label small">Full Name</label>
                        <input type="text" name="full_name" class="form-control" required value="<?= Validator::e($_POST['full_name'] ?? '') ?>">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Username</label>
                        <input type="text" name="username" class="form-control" required value="<?= Validator::e($_POST['username'] ?? '') ?>">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Email</label>
                        <input type="email" name="email" class="form-control" required value="<?= Validator::e($_POST['email'] ?? '') ?>">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Password (10+ chars, upper, lower, digit, symbol)</label>
                        <input type="password" name="password" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-info w-100 text-dark fw-semibold">Create Account</button>
                </form>
                <div class="mt-3 text-center small"><a href="login.php" class="text-info">Back to Sign In</a></div>
            <?php endif; ?>
        </div>
    </div>
</div>
</body>
</html>
