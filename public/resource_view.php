<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$c = sg_container();
$session = $c->session;

// Layer 4: Direct URL Access Protection (Scenario 8)
// Even if an unauthenticated user hits resource_view.php?id=5 directly, evaluate via AuthorizationEngine and return 403!
$userId = $session->getUserId();
$user = ($userId !== null && $session->isAuthenticated()) ? sg_load_user_profile($userId) : null;

$resourceId = (int) ($_GET['id'] ?? $_POST['resource_id'] ?? 0);
$uuid = trim((string) ($_GET['uuid'] ?? ''));
$resource = $resourceId > 0
    ? $c->resources->findById($resourceId)
    : ($uuid !== '' ? $c->resources->findByUuid($uuid) : null);

if ($resource === null) {
    http_response_code(404);
    exit('Protected resource not found.');
}

$isDownload = isset($_GET['download']) && $_GET['download'] === '1';
$action = ($_SERVER['REQUEST_METHOD'] === 'POST') ? 'update' : ($isDownload ? 'download' : 'read');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    sg_handle_post_csrf();
    try {
        $c->resources->updateContent(
            (int) $resource['id'],
            (int) ($user['id'] ?? 0),
            (string) ($_POST['title'] ?? ''),
            (string) ($_POST['description'] ?? ''),
            (string) ($_POST['content'] ?? '')
        );
        sg_set_flash('success', 'Resource updated after passing RBAC + ABAC + DAC + MAC checks.');
        sg_redirect('resource_view.php?id=' . (int) $resource['id']);
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('resource_view.php?id=' . (int) $resource['id']);
    }
}

$decision = $c->authz->evaluate($user ? (int) $user['id'] : null, $action, $resource, null, true);

if (!$decision['allowed']) {
    http_response_code(403);
}

// Handle authorized file download
if ($decision['allowed'] && $isDownload) {
    $fullPath = $c->resources->getProtectedFileFullPath($resource);
    if ($fullPath !== null) {
        header('Content-Type: ' . ($resource['mime_type'] ?: 'application/octet-stream'));
        header('Content-Disposition: attachment; filename="' . basename((string) $resource['original_filename']) . '"');
        header('Content-Length: ' . filesize($fullPath));
        readfile($fullPath);
        exit;
    }
    // Fallback download of text content
    $filename = preg_replace('/[^a-zA-Z0-9_-]/', '_', (string) $resource['title']) . '.txt';
    header('Content-Type: text/plain; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    echo (string) ($resource['content'] ?? '');
    exit;
}

if ($user !== null) {
    sg_render_header('Protected Resource Viewer', 'resources', $user);
} else {
    ?>
    <!DOCTYPE html><html lang="en" data-bs-theme="dark"><head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Denied — SecureGate</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="assets/css/securegate.css" rel="stylesheet">
    </head><body class="sg-body p-4"><div class="container" style="max-width:860px;">
    <?php
}
?>

<div class="sg-card mb-4">
    <div class="sg-card-header">
        <div>
            <span class="badge bg-<?= $decision['allowed'] ? 'success' : 'danger' ?> me-2"><?= Validator::e($decision['decision']) ?></span>
            <span><?= $decision['allowed'] ? Validator::e($resource['title']) : 'Protected Resource Access Blocked (HTTP 403)' ?></span>
        </div>
        <?php if ($decision['allowed']): ?>
            <?= sg_class_badge((int) $resource['classification_level'], (string) $resource['classification_label']) ?>
        <?php endif; ?>
    </div>
    <div class="sg-card-body">
        <?php if (!$decision['allowed']): ?>
            <div class="alert alert-danger">
                <strong>Access Denied:</strong> <?= Validator::e($decision['reason']) ?>
            </div>
            <p class="small text-secondary">
                Protected resource contents are withheld by Layer 4 Resource Protection. Review the 8-step Central Authorization Engine evaluation below to see which layer(s) blocked the request.
            </p>
        <?php else: ?>
            <div class="row g-3 small text-secondary mb-3">
                <div class="col-md-3"><strong>Owner:</strong> <?= Validator::e($resource['owner_username']) ?></div>
                <div class="col-md-3"><strong>Department:</strong> <?= Validator::e($resource['department']) ?></div>
                <div class="col-md-3"><strong>Sensitivity:</strong> <?= Validator::e(strtoupper((string) $resource['sensitivity_level'])) ?></div>
                <div class="col-md-3"><strong>UUID:</strong> <code><?= Validator::e($resource['uuid']) ?></code></div>
            </div>
            <p class="text-light"><?= Validator::e($resource['description']) ?></p>
            <div class="p-3 rounded border border-secondary-subtle bg-dark-subtle sg-mono small mb-3" style="white-space:pre-wrap;"><?= Validator::e($resource['content']) ?></div>
            <div class="d-flex gap-2 mb-4">
                <a href="resource_view.php?id=<?= (int) $resource['id'] ?>&download=1" class="btn btn-sm btn-info text-dark fw-semibold">
                    <i class="bi bi-download me-1"></i> Authorized Download
                </a>
                <a href="resources.php" class="btn btn-sm btn-outline-secondary">Back to Resources</a>
            </div>

            <details class="border-top border-secondary-subtle pt-3">
                <summary class="small fw-semibold text-info" style="cursor:pointer;">Edit Resource Content (Tests MAC No-Write-Down &amp; DAC Update)</summary>
                <form method="post" action="resource_view.php?id=<?= (int) $resource['id'] ?>" class="mt-3">
                    <?= Csrf::field($session) ?>
                    <input type="hidden" name="resource_id" value="<?= (int) $resource['id'] ?>">
                    <div class="mb-2">
                        <label class="form-label small">Title</label>
                        <input type="text" name="title" class="form-control form-control-sm" value="<?= Validator::e($resource['title']) ?>" required>
                    </div>
                    <div class="mb-2">
                        <label class="form-label small">Description</label>
                        <input type="text" name="description" class="form-control form-control-sm" value="<?= Validator::e($resource['description']) ?>">
                    </div>
                    <div class="mb-2">
                        <label class="form-label small">Content</label>
                        <textarea name="content" class="form-control form-control-sm" rows="4"><?= Validator::e($resource['content']) ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-sm btn-warning text-dark fw-semibold">Save Update</button>
                </form>
            </details>
        <?php endif; ?>
    </div>
</div>

<div class="sg-card">
    <div class="sg-card-header">
        <span><i class="bi bi-diagram-3 text-info me-2"></i>Central Authorization Engine — 8-Step Policy Evaluation Summary</span>
        <span class="small text-secondary"><?= Validator::e($decision['timestamp']) ?></span>
    </div>
    <div class="sg-card-body p-0">
        <table class="table table-sm mb-0 small">
            <thead><tr><th>Step</th><th>Security Check</th><th>Status</th><th>Evaluation Detail</th></tr></thead>
            <tbody>
                <?php foreach ($decision['policy_summary'] as $chk): ?>
                    <tr>
                        <td>#<?= (int) $chk['step'] ?></td>
                        <td class="fw-semibold"><?= Validator::e($chk['name']) ?></td>
                        <td>
                            <span class="badge bg-<?= $chk['status'] === 'PASS' ? 'success' : ($chk['status'] === 'FAIL' ? 'danger' : 'secondary') ?>">
                                <?= Validator::e($chk['status']) ?>
                            </span>
                        </td>
                        <td class="text-secondary"><?= Validator::e($chk['detail']) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php
if ($user !== null) {
    sg_render_footer();
} else {
    echo '<div class="mt-3"><a href="login.php" class="btn btn-info btn-sm text-dark fw-semibold">Sign In to SecureGate</a></div></div></body></html>';
}
