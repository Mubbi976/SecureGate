<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$c = sg_container();
$info = null;
$demoResetUrl = null;
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $email = (string) ($_POST['email'] ?? '');
        $token = $c->auth->requestPasswordReset($email);
        $info = 'If an active account matches that email address, a single-use password reset token has been generated (expires in 30 minutes).';
        if ($token !== null && ($c->appConfig['app']['env'] ?? 'local') === 'local') {
            $demoResetUrl = 'reset_password.php?token=' . urlencode($token);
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
    <title>Password Reset Request — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
</head>
<body class="sg-body">
<div class="sg-auth-wrapper">
    <div class="container" style="max-width: 460px;">
        <div class="sg-card p-4">
            <h1 class="h4 fw-bold mb-2">Reset Password</h1>
            <p class="text-secondary small mb-3">Enter your account email to generate a secure SHA-256-hashed reset token.</p>

            <?php if ($error !== null): ?><div class="alert alert-danger small"><?= Validator::e($error) ?></div><?php endif; ?>
            <?php if ($info !== null): ?><div class="alert alert-info small"><?= Validator::e($info) ?></div><?php endif; ?>
            <?php if ($demoResetUrl !== null): ?>
                <div class="alert alert-warning small">
                    <strong>Local Educational Mode:</strong> No SMTP server is configured in XAMPP, so your single-use reset link is shown here:<br>
                    <a class="text-break" href="<?= Validator::e($demoResetUrl) ?>"><?= Validator::e($demoResetUrl) ?></a>
                </div>
            <?php endif; ?>

            <form method="post" action="forgot_password.php">
                <?= Csrf::field($c->session) ?>
                <div class="mb-3">
                    <label class="form-label small">Account Email</label>
                    <input type="email" name="email" class="form-control" required placeholder="user@securegate.local">
                </div>
                <button type="submit" class="btn btn-info w-100 text-dark fw-semibold">Request Reset Token</button>
            </form>
            <div class="mt-3 text-center small"><a href="login.php" class="text-info">Back to Sign In</a></div>
        </div>
    </div>
</div>
</body>
</html>
