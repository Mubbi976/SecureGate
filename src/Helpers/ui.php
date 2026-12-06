<?php
declare(strict_types=1);

/**
 * UI Shared Helpers, Auth Guards, and Layout Renderer.
 */

require_once __DIR__ . '/bootstrap.php';

use SecureGate\Core\AppException;
use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

function sg_container(): SecureGateContainer
{
    static $container = null;
    if ($container === null) {
        global $appConfig, $secConfig;
        $container = new SecureGateContainer($appConfig, $secConfig);
    }
    return $container;
}

function sg_set_flash(string $type, string $message): void
{
    sg_container()->session->set('_flash', ['type' => $type, 'message' => $message]);
}

function sg_pop_flash(): ?array
{
    $session = sg_container()->session;
    $flash = $session->get('_flash');
    $session->remove('_flash');
    return is_array($flash) ? $flash : null;
}

function sg_redirect(string $path): never
{
    header('Location: ' . $path, true, 302);
    exit;
}

function sg_require_auth(): array
{
    $c = sg_container();
    $session = $c->session;
    $stage = $session->get('auth_stage');

    if ($stage === 'mfa_pending') {
        sg_redirect('mfa_verify.php');
    }
    if ($stage === 'mfa_enroll_required') {
        $current = basename($_SERVER['PHP_SELF'] ?? '');
        if ($current !== 'security_settings.php') {
            sg_redirect('security_settings.php?enroll_required=1');
        }
    }

    if (!$session->isAuthenticated() && $stage !== 'mfa_enroll_required') {
        sg_redirect('login.php');
    }

    $userId = $session->getUserId();
    $user = $userId !== null ? sg_load_user_profile($userId) : null;
    if ($user === null || $user['status'] !== 'active') {
        $session->destroy();
        sg_redirect('login.php');
    }
    return $user;
}

function sg_load_user_profile(int $userId): ?array
{
    $c = sg_container();
    $user = $c->db->fetchOne(
        'SELECT u.*, ua.department, ua.designation, ua.clearance_level, ua.clearance_label, ua.employment_status,
                ms.is_enabled AS mfa_enabled, ms.is_required AS mfa_required
         FROM users u
         LEFT JOIN user_attributes ua ON ua.user_id = u.id
         LEFT JOIN mfa_settings ms ON ms.user_id = u.id
         WHERE u.id = ?',
        [$userId]
    );
    if ($user === null) {
        return null;
    }
    $user['roles'] = $c->rbac->getUserRoles($userId);
    $user['permissions'] = $c->rbac->getEffectivePermissionSlugs($userId);
    return $user;
}

function sg_has_perm(array $user, string $perm): bool
{
    return in_array($perm, $user['permissions'] ?? [], true);
}

function sg_class_badge(int $level, string $label): string
{
    $level = max(1, min(5, $level));
    return '<span class="badge badge-class-' . $level . '">' . Validator::e($label) . ' (L' . $level . ')</span>';
}

function sg_handle_post_csrf(): void
{
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        Csrf::verify(sg_container()->session, $_POST['csrf_token'] ?? null);
    }
}

function sg_safe_error_message(\Throwable $e): string
{
    if ($e instanceof AppException) {
        return $e->getSafeMessage();
    }
    return 'An unexpected security or system error occurred. Please check logs or contact an administrator.';
}

function sg_render_header(string $pageTitle, string $activeNav, array $user): void
{
    $c = sg_container();
    $env = $c->session->getEnvironmentContext();
    $flash = sg_pop_flash();
    $roleNames = implode(', ', array_column($user['roles'], 'name')) ?: 'Unassigned';
    $perms = $user['permissions'] ?? [];

    $navItems = [
        ['slug' => 'dashboard',       'href' => 'dashboard.php',         'icon' => 'bi-speedometer2',      'label' => 'Dashboard',               'show' => true],
        ['slug' => 'resources',       'href' => 'resources.php',         'icon' => 'bi-folder2-lock',      'label' => 'My Resources',            'show' => true],
        ['slug' => 'access_control',  'href' => 'access_control.php',    'icon' => 'bi-person-badge',      'label' => 'Access Control',          'show' => in_array('user.view', $perms, true) || in_array('role.manage', $perms, true) || in_array('classification.manage', $perms, true)],
        ['slug' => 'policies',        'href' => 'policies.php',          'icon' => 'bi-sliders2-vertical', 'label' => 'Security Policies',       'show' => in_array('policy.view', $perms, true) || in_array('policy.manage', $perms, true)],
        ['slug' => 'security',        'href' => 'security_settings.php', 'icon' => 'bi-shield-lock',       'label' => 'MFA & Account Security',  'show' => true],
        ['slug' => 'audit',           'href' => 'audit_logs.php',        'icon' => 'bi-journal-check',     'label' => 'Audit Logs',              'show' => in_array('audit.view', $perms, true)],
        ['slug' => 'architecture',    'href' => 'architecture.php',      'icon' => 'bi-layers',            'label' => 'Defense Architecture',    'show' => true],
        ['slug' => 'tests',           'href' => 'test_scenarios.php',    'icon' => 'bi-bug',               'label' => 'Scenario Test Lab',       'show' => true],
        ['slug' => 'settings',        'href' => 'system_settings.php',   'icon' => 'bi-gear',              'label' => 'System Settings',         'show' => in_array('system.settings', $perms, true)],
    ];
    ?>
<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= Validator::e($pageTitle) ?> — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
</head>
<body class="sg-body">
<div class="sg-layout">
    <aside class="sg-sidebar" id="sgSidebar">
        <div class="sg-brand">
            <div class="d-flex align-items-center gap-2">
                <i class="bi bi-shield-shaded text-info fs-4"></i>
                <div>
                    <div class="sg-brand-title">SecureGate</div>
                    <div class="text-secondary small">Zero-Trust Access Control</div>
                </div>
            </div>
        </div>
        <nav class="sg-nav">
            <div class="sg-nav-section">Security Workspace</div>
            <?php foreach ($navItems as $item): ?>
                <?php if ($item['show']): ?>
                    <a class="sg-nav-link <?= $activeNav === $item['slug'] ? 'active' : '' ?>" href="<?= Validator::e($item['href']) ?>">
                        <i class="bi <?= Validator::e($item['icon']) ?>"></i>
                        <span><?= Validator::e($item['label']) ?></span>
                    </a>
                <?php endif; ?>
            <?php endforeach; ?>
        </nav>
        <div class="p-3 border-top border-secondary-subtle">
            <div class="small text-secondary mb-1">Signed in as</div>
            <div class="fw-semibold text-truncate"><?= Validator::e($user['full_name']) ?></div>
            <div class="small text-info text-truncate mb-2"><?= Validator::e($roleNames) ?></div>
            <form method="post" action="logout.php">
                <?= Csrf::field($c->session) ?>
                <button type="submit" class="btn btn-outline-danger btn-sm w-100">
                    <i class="bi bi-box-arrow-right me-1"></i> Sign Out
                </button>
            </form>
        </div>
    </aside>

    <div class="sg-main">
        <header class="sg-topbar">
            <div class="d-flex align-items-center gap-3">
                <button type="button" class="btn btn-outline-secondary btn-sm d-lg-none" id="sgSidebarToggle" aria-label="Toggle Menu">
                    <i class="bi bi-list"></i>
                </button>
                <h1 class="h5 mb-0 fw-semibold"><?= Validator::e($pageTitle) ?></h1>
            </div>
            <div class="d-flex align-items-center flex-wrap gap-2 small">
                <?= sg_class_badge((int) ($user['clearance_level'] ?? 1), (string) ($user['clearance_label'] ?? 'Public')) ?>
                <?php if ($env['mfa_verified']): ?>
                    <span class="badge bg-success-subtle text-success border border-success-subtle"><i class="bi bi-patch-check-fill me-1"></i>MFA Verified</span>
                <?php else: ?>
                    <span class="badge bg-warning-subtle text-warning border border-warning-subtle"><i class="bi bi-exclamation-triangle me-1"></i>MFA Unverified</span>
                <?php endif; ?>
                <?php if ($env['device_trusted']): ?>
                    <span class="badge bg-info-subtle text-info border border-info-subtle"><i class="bi bi-laptop me-1"></i>Trusted Device</span>
                <?php else: ?>
                    <span class="badge bg-danger-subtle text-danger border border-danger-subtle"><i class="bi bi-shield-exclamation me-1"></i>Untrusted Device</span>
                <?php endif; ?>
                <span class="badge bg-secondary-subtle text-light border border-secondary-subtle">
                    <i class="bi bi-globe2 me-1"></i><?= Validator::e(ucfirst((string) $env['network_type'])) ?>
                </span>
            </div>
        </header>

        <main class="sg-content">
            <?php if ($flash !== null): ?>
                <div class="alert alert-<?= Validator::e($flash['type']) ?> alert-dismissible fade show" role="alert">
                    <?= Validator::e($flash['message']) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                </div>
            <?php endif; ?>
    <?php
}

function sg_render_footer(): void
{
    ?>
        </main>
        <footer class="px-4 py-3 border-top border-secondary-subtle text-secondary small d-flex justify-content-between flex-wrap gap-2">
            <span>SecureGate — Multi-Layer Access Control &amp; Authentication System (Educational Defense-in-Depth Lab)</span>
            <span>RBAC · ABAC · DAC · MAC · TOTP MFA · Deny-by-Default</span>
        </footer>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
<script src="assets/js/app.js"></script>
</body>
</html>
    <?php
}
