<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$c = sg_container();
$token = (string) ($_GET['token'] ?? $_POST['token'] ?? '');
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $newPass = (string) ($_POST['password'] ?? '');
        $confirm = (string) ($_POST['confirm_password'] ?? '');
        if ($newPass !== $confirm) {
            throw new \SecureGate\Core\ValidationException('Password confirmation does not match.');
        }
        $c->auth->completePasswordReset($token, $newPass);
        sg_set_flash('success', 'Password reset succeeded. All prior sessions have been revoked. Please sign in.');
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
    <title>Set New Password — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
</head>
<body class="sg-body">
<div class="sg-auth-wrapper">
    <div class="container" style="max-width: 460px;">
        <div class="sg-card p-4">
            <h1 class="h4 fw-bold mb-2">Choose New Password</h1>
            <p class="text-secondary small mb-3">Minimum 10 characters with uppercase, lowercase, number, and special symbol.</p>
            <?php if ($error !== null): ?><div class="alert alert-danger small"><?= Validator::e($error) ?></div><?php endif; ?>
            <form method="post" action="reset_password.php">
                <?= Csrf::field($c->session) ?>
                <input type="hidden" name="token" value="<?= Validator::e($token) ?>">
                <div class="mb-3">
                    <label class="form-label small">New Password</label>
                    <input type="password" name="password" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small">Confirm Password</label>
                    <input type="password" name="confirm_password" class="form-control" required>
                </div>
                <button type="submit" class="btn btn-info w-100 text-dark fw-semibold">Update Password</button>
            </form>
        </div>
    </div>
</div>
</body>
</html>
