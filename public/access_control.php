<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$actorId = (int) $user['id'];

if (!sg_has_perm($user, 'user.view') && !sg_has_perm($user, 'role.manage') && !sg_has_perm($user, 'classification.manage')) {
    http_response_code(403);
    sg_set_flash('danger', 'RBAC Denied: You lack permissions to view Access Control administration.');
    sg_redirect('dashboard.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $op = (string) ($_POST['op'] ?? '');

        if ($op === 'assign_role') {
            $c->authz->authorizeOrFail($actorId, 'role.manage');
            $c->rbac->assignRoleToUser((int) $_POST['user_id'], (int) $_POST['role_id'], $actorId);
            sg_set_flash('success', 'Role assigned successfully.');
        } elseif ($op === 'revoke_role') {
            $c->authz->authorizeOrFail($actorId, 'role.manage');
            $c->rbac->removeRoleFromUser((int) $_POST['user_id'], (int) $_POST['role_id'], $actorId);
            sg_set_flash('info', 'Role revoked from user.');
        } elseif ($op === 'create_role') {
            $c->authz->authorizeOrFail($actorId, 'role.manage');
            $c->rbac->createRole(
                (string) ($_POST['name'] ?? ''),
                (string) ($_POST['slug'] ?? ''),
                (string) ($_POST['description'] ?? ''),
                (int) ($_POST['hierarchy_level'] ?? 10),
                $actorId
            );
            sg_set_flash('success', 'New role created.');
        } elseif ($op === 'update_role_perms') {
            $c->authz->authorizeOrFail($actorId, 'role.manage');
            $c->rbac->setRolePermissions((int) $_POST['role_id'], $_POST['perm_ids'] ?? [], $actorId);
            sg_set_flash('success', 'Role permissions updated.');
        } elseif ($op === 'update_user_attrs') {
            $c->authz->authorizeOrFail($actorId, 'user.manage');
            $targetId = (int) ($_POST['user_id'] ?? 0);
            $dept = Validator::sanitizeText((string) ($_POST['department'] ?? 'General'), 60);
            $desig = Validator::sanitizeText((string) ($_POST['designation'] ?? 'Staff'), 80);
            $empStatus = Validator::validateEnum((string) ($_POST['employment_status'] ?? 'full_time'), ['full_time', 'contractor', 'intern', 'terminated'], 'employment status');
            $clearance = Validator::validateIntRange($_POST['clearance_level'] ?? 1, 1, 5, 'clearance');
            $status = Validator::validateEnum((string) ($_POST['status'] ?? 'active'), ['active', 'locked', 'suspended', 'inactive'], 'account status');

            $c->db->execute('UPDATE users SET status = ?, failed_login_attempts = IF(?="active",0,failed_login_attempts), locked_until = IF(?="active",NULL,locked_until) WHERE id = ?', [$status, $status, $status, $targetId]);
            $c->db->execute('UPDATE user_attributes SET department = ?, designation = ?, employment_status = ? WHERE user_id = ?', [$dept, $desig, $empStatus, $targetId]);
            $c->mac->setUserClearance($targetId, $clearance, $actorId, true);
            $c->audit->log('user_attributes_updated', 'admin', 'user.manage', 'GRANTED', $actorId, null, null, "Updated attributes & clearance for user ID {$targetId}.", null, 'medium');
            sg_set_flash('success', 'User attributes and clearance updated.');
        } elseif ($op === 'reset_user_mfa') {
            $c->authz->authorizeOrFail($actorId, 'user.manage');
            $c->auth->resetMfa((int) $_POST['user_id'], $actorId);
            sg_set_flash('warning', 'Target user MFA reset.');
        } elseif ($op === 'set_mac_classification') {
            $c->authz->authorizeOrFail($actorId, 'classification.manage');
            $c->mac->setResourceClassification((int) $_POST['resource_id'], (int) $_POST['classification_level'], $actorId, true);
            sg_set_flash('success', 'Mandatory resource classification updated.');
        }
        sg_redirect('access_control.php');
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('access_control.php');
    }
}

$usersList = $c->db->fetchAll(
    'SELECT u.*, ua.department, ua.designation, ua.clearance_level, ua.clearance_label, ua.employment_status, ms.is_enabled AS mfa_enabled
     FROM users u
     LEFT JOIN user_attributes ua ON ua.user_id = u.id
     LEFT JOIN mfa_settings ms ON ms.user_id = u.id
     ORDER BY u.id ASC'
);
foreach ($usersList as &$uItem) {
    $uItem['roles'] = $c->rbac->getUserRoles((int) $uItem['id']);
}
unset($uItem);

$roles = $c->rbac->listRolesWithPermissions();
$allPermissions = $c->rbac->listAllPermissions();
$resources = $c->resources->listAllWithOwner();
$dacOverview = $c->db->fetchAll(
    'SELECT rp.*, r.title AS resource_title, r.classification_label, u.username, g.username AS granted_by_name
     FROM resource_permissions rp
     JOIN resources r ON r.id = rp.resource_id
     JOIN users u ON u.id = rp.user_id
     JOIN users g ON g.id = rp.granted_by
     ORDER BY rp.id DESC'
);

sg_render_header('Access Control (RBAC, MAC & DAC)', 'access_control', $user);
?>

<ul class="nav nav-tabs mb-4" role="tablist">
    <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#tabUsers" type="button">Users &amp; Clearances</button></li>
    <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabRoles" type="button">RBAC Roles &amp; Matrix</button></li>
    <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabMac" type="button">MAC Classifications</button></li>
    <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabDac" type="button">DAC Grants Overview</button></li>
</ul>

<div class="tab-content">
    <!-- Users & Clearances -->
    <div class="tab-pane fade show active" id="tabUsers">
        <div class="sg-card">
            <div class="sg-card-header"><span>User Directory, Role Assignments &amp; Subject Attributes</span></div>
            <div class="sg-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0 small">
                        <thead>
                            <tr><th>User</th><th>Roles (RBAC)</th><th>Subject Attributes &amp; MAC Clearance</th><th>MFA</th><th>Actions</th></tr>
                        </thead>
                        <tbody>
                            <?php foreach ($usersList as $u): ?>
                                <tr>
                                    <td>
                                        <div class="fw-semibold"><?= Validator::e($u['full_name']) ?></div>
                                        <div class="text-secondary"><code><?= Validator::e($u['username']) ?></code> · <?= Validator::e($u['status']) ?></div>
                                    </td>
                                    <td>
                                        <?php foreach ($u['roles'] as $ur): ?>
                                            <span class="badge bg-info-subtle text-info me-1"><?= Validator::e($ur['name']) ?></span>
                                        <?php endforeach; ?>
                                        <?php if (sg_has_perm($user, 'role.manage')): ?>
                                            <form method="post" action="access_control.php" class="d-flex gap-1 mt-2">
                                                <?= Csrf::field($c->session) ?>
                                                <input type="hidden" name="op" value="assign_role">
                                                <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                                                <select name="role_id" class="form-select form-select-sm" style="max-width:170px;">
                                                    <?php foreach ($roles as $role): ?>
                                                        <option value="<?= (int) $role['id'] ?>"><?= Validator::e($role['name']) ?></option>
                                                    <?php endforeach; ?>
                                                </select>
                                                <button type="submit" class="btn btn-sm btn-outline-info">Assign</button>
                                            </form>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if (sg_has_perm($user, 'user.manage')): ?>
                                            <form method="post" action="access_control.php" class="row g-1 align-items-center">
                                                <?= Csrf::field($c->session) ?>
                                                <input type="hidden" name="op" value="update_user_attrs">
                                                <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                                                <div class="col-auto"><input type="text" name="department" class="form-control form-control-sm" style="width:110px;" value="<?= Validator::e($u['department'] ?? '') ?>" title="Department"></div>
                                                <div class="col-auto"><input type="text" name="designation" class="form-control form-control-sm" style="width:130px;" value="<?= Validator::e($u['designation'] ?? '') ?>" title="Designation"></div>
                                                <div class="col-auto">
                                                    <select name="clearance_level" class="form-select form-select-sm">
                                                        <?php foreach (\SecureGate\Services\MacService::LEVELS as $lvl => $lbl): ?>
                                                            <option value="<?= $lvl ?>" <?= ((int) $u['clearance_level'] === $lvl) ? 'selected' : '' ?>>L<?= $lvl ?> <?= Validator::e($lbl) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>
                                                <div class="col-auto">
                                                    <select name="employment_status" class="form-select form-select-sm">
                                                        <?php foreach (['full_time', 'contractor', 'intern', 'terminated'] as $es): ?>
                                                            <option value="<?= $es ?>" <?= ($u['employment_status'] === $es) ? 'selected' : '' ?>><?= Validator::e($es) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>
                                                <div class="col-auto">
                                                    <select name="status" class="form-select form-select-sm">
                                                        <?php foreach (['active', 'locked', 'suspended', 'inactive'] as $st): ?>
                                                            <option value="<?= $st ?>" <?= ($u['status'] === $st) ? 'selected' : '' ?>><?= Validator::e($st) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>
                                                <div class="col-auto"><button type="submit" class="btn btn-sm btn-outline-success">Save</button></div>
                                            </form>
                                        <?php else: ?>
                                            <?= sg_class_badge((int) ($u['clearance_level'] ?? 1), (string) ($u['clearance_label'] ?? 'Public')) ?>
                                            <div class="text-secondary mt-1"><?= Validator::e($u['department'] ?? '') ?> · <?= Validator::e($u['employment_status'] ?? '') ?></div>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <span class="badge bg-<?= !empty($u['mfa_enabled']) ? 'success' : 'secondary' ?>"><?= !empty($u['mfa_enabled']) ? 'Enabled' : 'Off' ?></span>
                                    </td>
                                    <td>
                                        <?php if (sg_has_perm($user, 'user.manage') && !empty($u['mfa_enabled'])): ?>
                                            <form method="post" action="access_control.php">
                                                <?= Csrf::field($c->session) ?>
                                                <input type="hidden" name="op" value="reset_user_mfa">
                                                <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                                                <button type="submit" class="btn btn-sm btn-outline-warning" data-confirm="Reset MFA for this user?">Reset MFA</button>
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
    </div>

    <!-- RBAC Roles -->
    <div class="tab-pane fade" id="tabRoles">
        <div class="row g-4">
            <div class="col-lg-8">
                <?php foreach ($roles as $role): ?>
                    <?php $assignedIds = array_column($role['permissions'], 'id'); ?>
                    <div class="sg-card mb-3">
                        <div class="sg-card-header">
                            <span><?= Validator::e($role['name']) ?> <code class="ms-2"><?= Validator::e($role['slug']) ?></code></span>
                            <span class="badge bg-secondary">Hierarchy: <?= (int) $role['hierarchy_level'] ?></span>
                        </div>
                        <div class="sg-card-body small">
                            <p class="text-secondary mb-2"><?= Validator::e($role['description']) ?></p>
                            <form method="post" action="access_control.php">
                                <?= Csrf::field($c->session) ?>
                                <input type="hidden" name="op" value="update_role_perms">
                                <input type="hidden" name="role_id" value="<?= (int) $role['id'] ?>">
                                <div class="row g-2 mb-2">
                                    <?php foreach ($allPermissions as $perm): ?>
                                        <div class="col-md-4 col-sm-6">
                                            <label class="d-flex align-items-center gap-1">
                                                <input type="checkbox" name="perm_ids[]" value="<?= (int) $perm['id'] ?>"
                                                       <?= in_array($perm['id'], $assignedIds, false) ? 'checked' : '' ?>
                                                       <?= sg_has_perm($user, 'role.manage') ? '' : 'disabled' ?>>
                                                <span><?= Validator::e($perm['slug']) ?></span>
                                            </label>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                                <?php if (sg_has_perm($user, 'role.manage')): ?>
                                    <button type="submit" class="btn btn-sm btn-outline-info">Update Role Permissions</button>
                                <?php endif; ?>
                            </form>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
            <div class="col-lg-4">
                <div class="sg-card">
                    <div class="sg-card-header"><span>Create Custom Role</span></div>
                    <div class="sg-card-body">
                        <?php if (!sg_has_perm($user, 'role.manage')): ?>
                            <div class="alert alert-secondary small mb-0">Requires <code>role.manage</code> permission.</div>
                        <?php else: ?>
                            <form method="post" action="access_control.php">
                                <?= Csrf::field($c->session) ?>
                                <input type="hidden" name="op" value="create_role">
                                <div class="mb-2"><label class="form-label small">Role Name</label><input type="text" name="name" class="form-control form-control-sm" required></div>
                                <div class="mb-2"><label class="form-label small">Slug</label><input type="text" name="slug" class="form-control form-control-sm" required placeholder="e.g. auditor"></div>
                                <div class="mb-2"><label class="form-label small">Hierarchy Level (1-99)</label><input type="number" name="hierarchy_level" class="form-control form-control-sm" value="30" min="1" max="99"></div>
                                <div class="mb-3"><label class="form-label small">Description</label><textarea name="description" class="form-control form-control-sm" rows="2"></textarea></div>
                                <button type="submit" class="btn btn-info btn-sm w-100 text-dark fw-semibold">Create Role</button>
                            </form>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- MAC Classifications -->
    <div class="tab-pane fade" id="tabMac">
        <div class="sg-card">
            <div class="sg-card-header"><span>Mandatory Access Control (MAC) Resource Classifications</span></div>
            <div class="sg-card-body p-0">
                <table class="table table-sm align-middle mb-0 small">
                    <thead><tr><th>Resource</th><th>Owner</th><th>Current Classification</th><th>Update Classification (Admins Only)</th></tr></thead>
                    <tbody>
                        <?php foreach ($resources as $r): ?>
                            <tr>
                                <td><?= Validator::e($r['title']) ?></td>
                                <td><?= Validator::e($r['owner_username']) ?></td>
                                <td><?= sg_class_badge((int) $r['classification_level'], (string) $r['classification_label']) ?></td>
                                <td>
                                    <?php if (sg_has_perm($user, 'classification.manage')): ?>
                                        <form method="post" action="access_control.php" class="d-flex gap-2">
                                            <?= Csrf::field($c->session) ?>
                                            <input type="hidden" name="op" value="set_mac_classification">
                                            <input type="hidden" name="resource_id" value="<?= (int) $r['id'] ?>">
                                            <select name="classification_level" class="form-select form-select-sm" style="max-width:180px;">
                                                <?php foreach (\SecureGate\Services\MacService::LEVELS as $lvl => $lbl): ?>
                                                    <option value="<?= $lvl ?>" <?= ((int) $r['classification_level'] === $lvl) ? 'selected' : '' ?>>L<?= $lvl ?> <?= Validator::e($lbl) ?></option>
                                                <?php endforeach; ?>
                                            </select>
                                            <button type="submit" class="btn btn-sm btn-outline-warning">Apply MAC</button>
                                        </form>
                                    <?php else: ?>
                                        <span class="text-secondary">Restricted to Security/Super Admin</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- DAC Overview -->
    <div class="tab-pane fade" id="tabDac">
        <div class="sg-card">
            <div class="sg-card-header"><span>Discretionary Access Control (DAC) Active Grants</span></div>
            <div class="sg-card-body p-0">
                <table class="table table-sm mb-0 small">
                    <thead><tr><th>Resource</th><th>MAC Label</th><th>Recipient</th><th>Rights</th><th>Granted By</th></tr></thead>
                    <tbody>
                        <?php foreach ($dacOverview as $d): ?>
                            <tr>
                                <td><?= Validator::e($d['resource_title']) ?></td>
                                <td><?= Validator::e($d['classification_label']) ?></td>
                                <td><code><?= Validator::e($d['username']) ?></code></td>
                                <td>
                                    <?= $d['can_read'] ? 'R ' : '' ?>
                                    <?= $d['can_write'] ? 'W ' : '' ?>
                                    <?= $d['can_update'] ? 'U ' : '' ?>
                                    <?= $d['can_delete'] ? 'D ' : '' ?>
                                    <?= $d['can_download'] ? 'DL ' : '' ?>
                                    <?= $d['can_share'] ? 'S' : '' ?>
                                </td>
                                <td><?= Validator::e($d['granted_by_name']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
