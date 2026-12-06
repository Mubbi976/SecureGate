<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$userId = (int) $user['id'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $op = (string) ($_POST['op'] ?? '');

        if ($op === 'create_resource') {
            $newId = $c->resources->createResource($userId, $_POST, $_FILES['attachment'] ?? null);
            sg_set_flash('success', "Protected resource #{$newId} created successfully.");
            sg_redirect('resources.php');
        } elseif ($op === 'dac_grant') {
            $resId = (int) ($_POST['resource_id'] ?? 0);
            $targetId = (int) ($_POST['target_user_id'] ?? 0);
            $c->dac->grantPermission($resId, $targetId, [
                'can_read'     => !empty($_POST['can_read']),
                'can_write'    => !empty($_POST['can_write']),
                'can_update'   => !empty($_POST['can_update']),
                'can_delete'   => !empty($_POST['can_delete']),
                'can_download' => !empty($_POST['can_download']),
                'can_share'    => !empty($_POST['can_share']),
            ], $userId, $c->rbac->isSuperAdmin($userId));
            sg_set_flash('success', 'Discretionary (DAC) permissions updated.');
            sg_redirect('resources.php?share_id=' . $resId);
        } elseif ($op === 'dac_revoke') {
            $resId = (int) ($_POST['resource_id'] ?? 0);
            $targetId = (int) ($_POST['target_user_id'] ?? 0);
            $c->dac->revokePermission($resId, $targetId, $userId, $c->rbac->isSuperAdmin($userId));
            sg_set_flash('info', 'Discretionary access revoked.');
            sg_redirect('resources.php?share_id=' . $resId);
        } elseif ($op === 'delete_resource') {
            $resId = (int) ($_POST['resource_id'] ?? 0);
            $c->resources->deleteResource($resId, $userId);
            sg_set_flash('info', 'Resource deleted.');
            sg_redirect('resources.php');
        }
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('resources.php');
    }
}

$resources = $c->resources->listAllWithOwner();
$allUsers = $c->db->fetchAll(
    'SELECT u.id, u.username, u.full_name, ua.clearance_label
     FROM users u LEFT JOIN user_attributes ua ON ua.user_id = u.id
     WHERE u.status = "active" ORDER BY u.username'
);

$shareResourceId = (int) ($_GET['share_id'] ?? 0);
$shareResource = $shareResourceId > 0 ? $c->resources->findById($shareResourceId) : null;
$shareAcl = $shareResource !== null ? $c->dac->getResourceAcl($shareResourceId) : [];

sg_render_header('Protected Resources & DAC Sharing', 'resources', $user);
?>

<div class="row g-4">
    <div class="col-lg-8">
        <div class="sg-card mb-4">
            <div class="sg-card-header">
                <span><i class="bi bi-database-lock text-info me-2"></i>Protected Digital Resources</span>
                <span class="small text-secondary">Every open/download runs through Layer 3 Authorization</span>
            </div>
            <div class="sg-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0 small">
                        <thead>
                            <tr>
                                <th>Resource</th>
                                <th>Classification (MAC)</th>
                                <th>Owner (DAC)</th>
                                <th>Your Decision</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($resources as $r): ?>
                                <?php $eval = $c->authz->evaluate($userId, 'read', $r, null, false); ?>
                                <tr>
                                    <td>
                                        <div class="fw-semibold"><?= Validator::e($r['title']) ?></div>
                                        <div class="text-secondary">
                                            Dept: <?= Validator::e($r['department']) ?> ·
                                            Sensitivity: <span class="text-uppercase"><?= Validator::e($r['sensitivity_level']) ?></span>
                                            <?php if (!empty($r['original_filename'])): ?>
                                                · <i class="bi bi-paperclip"></i><?= Validator::e($r['original_filename']) ?>
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                    <td><?= sg_class_badge((int) $r['classification_level'], (string) $r['classification_label']) ?></td>
                                    <td>
                                        <?= Validator::e($r['owner_username']) ?>
                                        <?php if ((int) $r['owner_id'] === $userId): ?>
                                            <span class="badge bg-info-subtle text-info">You</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ($eval['allowed']): ?>
                                            <span class="badge bg-success">GRANTED</span>
                                        <?php else: ?>
                                            <span class="badge bg-danger" title="<?= Validator::e($eval['reason']) ?>">DENIED</span>
                                            <div class="text-secondary" style="font-size:0.75rem;max-width:220px;"><?= Validator::e($eval['reason']) ?></div>
                                        <?php endif; ?>
                                    </td>
                                    <td class="text-nowrap">
                                        <a href="resource_view.php?id=<?= (int) $r['id'] ?>" class="btn btn-sm btn-outline-info" title="Request Read Access (Logs Decision)">
                                            <i class="bi bi-eye"></i> Access
                                        </a>
                                        <?php if ($c->dac->canManageShares($userId, $r, $c->rbac->isSuperAdmin($userId))): ?>
                                            <a href="resources.php?share_id=<?= (int) $r['id'] ?>" class="btn btn-sm btn-outline-warning" title="Manage DAC Shares">
                                                <i class="bi bi-share"></i>
                                            </a>
                                        <?php endif; ?>
                                        <?php if ((int) $r['owner_id'] === $userId || sg_has_perm($user, 'resource.delete')): ?>
                                            <form method="post" action="resources.php" class="d-inline">
                                                <?= Csrf::field($c->session) ?>
                                                <input type="hidden" name="op" value="delete_resource">
                                                <input type="hidden" name="resource_id" value="<?= (int) $r['id'] ?>">
                                                <button type="submit" class="btn btn-sm btn-outline-danger" data-confirm="Delete this protected resource?" title="Delete">
                                                    <i class="bi bi-trash"></i>
                                                </button>
                                            </form>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <?php if ($shareResource !== null && $c->dac->canManageShares($userId, $shareResource, $c->rbac->isSuperAdmin($userId))): ?>
            <div class="sg-card">
                <div class="sg-card-header">
                    <span><i class="bi bi-people text-warning me-2"></i>DAC Sharing Panel: <?= Validator::e($shareResource['title']) ?></span>
                    <?= sg_class_badge((int) $shareResource['classification_level'], (string) $shareResource['classification_label']) ?>
                </div>
                <div class="sg-card-body">
                    <p class="small text-secondary">
                        Grant or revoke discretionary permissions. Note: MAC classifications and ABAC policies still apply at access time — a user with lower MAC clearance cannot read above their clearance even with a DAC grant.
                    </p>
                    <form method="post" action="resources.php" class="row g-2 align-items-end mb-4">
                        <?= Csrf::field($c->session) ?>
                        <input type="hidden" name="op" value="dac_grant">
                        <input type="hidden" name="resource_id" value="<?= (int) $shareResource['id'] ?>">
                        <div class="col-md-4">
                            <label class="form-label small">Recipient User</label>
                            <select name="target_user_id" class="form-select form-select-sm" required>
                                <?php foreach ($allUsers as $u): ?>
                                    <?php if ((int) $u['id'] !== (int) $shareResource['owner_id']): ?>
                                        <option value="<?= (int) $u['id'] ?>"><?= Validator::e($u['username']) ?> (<?= Validator::e($u['clearance_label'] ?? 'Public') ?>)</option>
                                    <?php endif; ?>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-6 small">
                            <div class="d-flex flex-wrap gap-3">
                                <label><input type="checkbox" name="can_read" value="1" checked> Read</label>
                                <label><input type="checkbox" name="can_download" value="1"> Download</label>
                                <label><input type="checkbox" name="can_write" value="1"> Write</label>
                                <label><input type="checkbox" name="can_update" value="1"> Update</label>
                                <label><input type="checkbox" name="can_delete" value="1"> Delete</label>
                                <label><input type="checkbox" name="can_share" value="1"> Re-Share</label>
                            </div>
                        </div>
                        <div class="col-md-2">
                            <button type="submit" class="btn btn-warning btn-sm w-100 text-dark fw-semibold">Grant</button>
                        </div>
                    </form>

                    <h6 class="small text-uppercase text-secondary">Current DAC Access List</h6>
                    <table class="table table-sm small mb-0">
                        <thead><tr><th>User</th><th>Clearance</th><th>Permissions</th><th></th></tr></thead>
                        <tbody>
                            <?php if (empty($shareAcl)): ?>
                                <tr><td colspan="4" class="text-secondary">No discretionary shares granted yet.</td></tr>
                            <?php else: ?>
                                <?php foreach ($shareAcl as $acl): ?>
                                    <tr>
                                        <td><?= Validator::e($acl['username']) ?></td>
                                        <td><?= Validator::e($acl['clearance_label'] ?? 'Public') ?></td>
                                        <td>
                                            <?php
                                            $p = [];
                                            if ($acl['can_read']) $p[] = 'Read';
                                            if ($acl['can_download']) $p[] = 'Download';
                                            if ($acl['can_write']) $p[] = 'Write';
                                            if ($acl['can_update']) $p[] = 'Update';
                                            if ($acl['can_delete']) $p[] = 'Delete';
                                            if ($acl['can_share']) $p[] = 'Share';
                                            echo Validator::e(implode(', ', $p) ?: 'None');
                                            ?>
                                        </td>
                                        <td class="text-end">
                                            <form method="post" action="resources.php" class="d-inline">
                                                <?= Csrf::field($c->session) ?>
                                                <input type="hidden" name="op" value="dac_revoke">
                                                <input type="hidden" name="resource_id" value="<?= (int) $shareResource['id'] ?>">
                                                <input type="hidden" name="target_user_id" value="<?= (int) $acl['user_id'] ?>">
                                                <button type="submit" class="btn btn-outline-danger btn-sm">Revoke</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <div class="col-lg-4">
        <div class="sg-card">
            <div class="sg-card-header">
                <span><i class="bi bi-file-earmark-plus text-info me-2"></i>Create Protected Resource</span>
            </div>
            <div class="sg-card-body">
                <?php if (!sg_has_perm($user, 'resource.create')): ?>
                    <div class="alert alert-secondary small mb-0">Your current role does not include <code>resource.create</code> permission.</div>
                <?php else: ?>
                    <form method="post" action="resources.php" enctype="multipart/form-data">
                        <?= Csrf::field($c->session) ?>
                        <input type="hidden" name="op" value="create_resource">
                        <div class="mb-2">
                            <label class="form-label small">Title</label>
                            <input type="text" name="title" class="form-control form-control-sm" required>
                        </div>
                        <div class="row g-2 mb-2">
                            <div class="col-6">
                                <label class="form-label small">Type</label>
                                <select name="resource_type" class="form-select form-select-sm">
                                    <option value="document">Document</option>
                                    <option value="report">Report</option>
                                    <option value="dataset">Dataset</option>
                                    <option value="config">Config</option>
                                    <option value="file">File</option>
                                </select>
                            </div>
                            <div class="col-6">
                                <label class="form-label small">Department</label>
                                <input type="text" name="department" class="form-control form-control-sm" value="<?= Validator::e($user['department'] ?? 'General') ?>" required>
                            </div>
                        </div>
                        <div class="row g-2 mb-2">
                            <div class="col-6">
                                <label class="form-label small">MAC Classification</label>
                                <select name="classification_level" class="form-select form-select-sm">
                                    <option value="1">1 - Public</option>
                                    <option value="2" selected>2 - Internal</option>
                                    <option value="3">3 - Confidential</option>
                                    <option value="4">4 - Secret</option>
                                    <option value="5">5 - Top Secret</option>
                                </select>
                            </div>
                            <div class="col-6">
                                <label class="form-label small">Sensitivity</label>
                                <select name="sensitivity_level" class="form-select form-select-sm">
                                    <option value="low">Low</option>
                                    <option value="medium" selected>Medium</option>
                                    <option value="high">High</option>
                                    <option value="critical">Critical</option>
                                </select>
                            </div>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small">Description</label>
                            <textarea name="description" class="form-control form-control-sm" rows="2"></textarea>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small">Protected Content</label>
                            <textarea name="content" class="form-control form-control-sm" rows="3" placeholder="Sensitive content stored behind Layer 3/4 authorization..."></textarea>
                        </div>
                        <div class="mb-3">
                            <label class="form-label small">Optional Attachment (.txt, .md, .pdf, .csv, .json)</label>
                            <input type="file" name="attachment" class="form-control form-control-sm">
                        </div>
                        <button type="submit" class="btn btn-info btn-sm w-100 text-dark fw-semibold">Create &amp; Protect</button>
                    </form>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
