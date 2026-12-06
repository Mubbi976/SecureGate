<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$actorId = (int) $user['id'];

if (!sg_has_perm($user, 'policy.view') && !sg_has_perm($user, 'policy.manage')) {
    http_response_code(403);
    sg_set_flash('danger', 'RBAC Denied: Missing policy.view permission.');
    sg_redirect('dashboard.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        sg_handle_post_csrf();
        $c->authz->authorizeOrFail($actorId, 'policy.manage');
        $op = (string) ($_POST['op'] ?? '');

        if ($op === 'create_policy') {
            $cats = $_POST['cond_category'] ?? [];
            $attrs = $_POST['cond_attr'] ?? [];
            $ops = $_POST['cond_op'] ?? [];
            $vals = $_POST['cond_val'] ?? [];
            $conditions = [];
            for ($i = 0; $i < count($cats); $i++) {
                if (trim((string) ($attrs[$i] ?? '')) !== '' && trim((string) ($vals[$i] ?? '')) !== '') {
                    $conditions[] = [
                        'category'        => $cats[$i],
                        'attribute_name'  => $attrs[$i],
                        'operator'        => $ops[$i] ?? 'eq',
                        'attribute_value' => $vals[$i],
                    ];
                }
            }
            $c->abac->createPolicy($_POST, $conditions, $actorId);
            sg_set_flash('success', 'ABAC policy created and activated.');
        } elseif ($op === 'toggle_policy') {
            $c->abac->togglePolicy((int) $_POST['policy_id'], ($_POST['is_active'] ?? '0') === '1', $actorId);
            sg_set_flash('info', 'Policy status updated.');
        } elseif ($op === 'delete_policy') {
            $c->abac->deletePolicy((int) $_POST['policy_id'], $actorId);
            sg_set_flash('warning', 'Policy deleted.');
        }
        sg_redirect('policies.php');
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('policies.php');
    }
}

$policies = $c->abac->listPolicies();
sg_render_header('ABAC Security Policy Engine', 'policies', $user);
?>

<div class="row g-4">
    <div class="col-lg-8">
        <div class="sg-card">
            <div class="sg-card-header">
                <span><i class="bi bi-sliders2-vertical text-info me-2"></i>Active &amp; Configured ABAC Policies</span>
                <span class="small text-secondary">Evaluated by ascending priority · Explicit DENY overrides ALLOW</span>
            </div>
            <div class="sg-card-body">
                <?php foreach ($policies as $p): ?>
                    <div class="border border-secondary-subtle rounded p-3 mb-3 <?= $p['is_active'] ? 'bg-dark-subtle' : 'opacity-50' ?>">
                        <div class="d-flex justify-content-between align-items-start gap-2 flex-wrap">
                            <div>
                                <span class="badge bg-<?= $p['effect'] === 'DENY' ? 'danger' : 'success' ?> me-1"><?= Validator::e($p['effect']) ?></span>
                                <span class="badge bg-secondary me-1">Priority <?= (int) $p['priority'] ?></span>
                                <?php if ($p['require_mfa']): ?>
                                    <span class="badge bg-warning-subtle text-warning me-1">Requires MFA</span>
                                <?php endif; ?>
                                <strong><?= Validator::e($p['name']) ?></strong>
                            </div>
                            <?php if (sg_has_perm($user, 'policy.manage')): ?>
                                <div class="d-flex gap-1">
                                    <form method="post" action="policies.php">
                                        <?= Csrf::field($c->session) ?>
                                        <input type="hidden" name="op" value="toggle_policy">
                                        <input type="hidden" name="policy_id" value="<?= (int) $p['id'] ?>">
                                        <input type="hidden" name="is_active" value="<?= $p['is_active'] ? '0' : '1' ?>">
                                        <button type="submit" class="btn btn-sm btn-outline-<?= $p['is_active'] ? 'warning' : 'success' ?>">
                                            <?= $p['is_active'] ? 'Disable' : 'Enable' ?>
                                        </button>
                                    </form>
                                    <form method="post" action="policies.php">
                                        <?= Csrf::field($c->session) ?>
                                        <input type="hidden" name="op" value="delete_policy">
                                        <input type="hidden" name="policy_id" value="<?= (int) $p['id'] ?>">
                                        <button type="submit" class="btn btn-sm btn-outline-danger" data-confirm="Delete this ABAC policy?">
                                            <i class="bi bi-trash"></i>
                                        </button>
                                    </form>
                                </div>
                            <?php endif; ?>
                        </div>
                        <div class="small text-secondary mt-1 mb-2"><?= Validator::e($p['description']) ?> · Action Scope: <code><?= Validator::e($p['action_scope']) ?></code></div>
                        <div class="d-flex flex-wrap gap-2 small">
                            <?php foreach ($p['conditions'] as $cond): ?>
                                <span class="badge bg-secondary-subtle text-light border border-secondary-subtle">
                                    <?= Validator::e($cond['category']) ?>.<?= Validator::e($cond['attribute_name']) ?>
                                    <span class="text-info"><?= Validator::e($cond['operator']) ?></span>
                                    <?= Validator::e($cond['attribute_value']) ?>
                                </span>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>

    <div class="col-lg-4">
        <div class="sg-card">
            <div class="sg-card-header"><span>Create ABAC Policy</span></div>
            <div class="sg-card-body">
                <?php if (!sg_has_perm($user, 'policy.manage')): ?>
                    <div class="alert alert-secondary small mb-0">Requires <code>policy.manage</code> permission and MFA verification.</div>
                <?php else: ?>
                    <form method="post" action="policies.php">
                        <?= Csrf::field($c->session) ?>
                        <input type="hidden" name="op" value="create_policy">
                        <div class="mb-2">
                            <label class="form-label small">Policy Name</label>
                            <input type="text" name="name" class="form-control form-control-sm" required placeholder="e.g. Research VPN Export Policy">
                        </div>
                        <div class="mb-2">
                            <label class="form-label small">Description</label>
                            <input type="text" name="description" class="form-control form-control-sm" required>
                        </div>
                        <div class="row g-2 mb-2">
                            <div class="col-6">
                                <label class="form-label small">Effect</label>
                                <select name="effect" class="form-select form-select-sm">
                                    <option value="ALLOW">ALLOW</option>
                                    <option value="DENY">DENY</option>
                                </select>
                            </div>
                            <div class="col-6">
                                <label class="form-label small">Priority (lower = first)</label>
                                <input type="number" name="priority" class="form-control form-control-sm" value="105" min="1" max="9999">
                            </div>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small">Action Scope (* or comma-separated)</label>
                            <input type="text" name="action_scope" class="form-control form-control-sm" value="read,download">
                        </div>
                        <div class="form-check mb-3 small">
                            <input type="checkbox" class="form-check-input" id="reqMfaChk" name="require_mfa" value="1">
                            <label class="form-check-label" for="reqMfaChk">Require MFA verification</label>
                        </div>

                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <span class="small fw-semibold text-info">Conditions (AND)</span>
                            <button type="button" class="btn btn-sm btn-outline-info" id="addConditionBtn">+ Add</button>
                        </div>

                        <div id="conditionsContainer">
                            <div class="condition-row border border-secondary-subtle rounded p-2 mb-2">
                                <div class="row g-1 mb-1">
                                    <div class="col-6">
                                        <select name="cond_category[]" class="form-select form-select-sm">
                                            <option value="subject">Subject</option>
                                            <option value="resource">Resource</option>
                                            <option value="environment">Environment</option>
                                            <option value="action">Action</option>
                                        </select>
                                    </div>
                                    <div class="col-6">
                                        <select name="cond_op[]" class="form-select form-select-sm">
                                            <option value="eq">eq (=)</option>
                                            <option value="neq">neq (!=)</option>
                                            <option value="gte">gte (&gt;=)</option>
                                            <option value="lte">lte (&lt;=)</option>
                                            <option value="in">in (list)</option>
                                            <option value="contains">contains</option>
                                        </select>
                                    </div>
                                </div>
                                <div class="row g-1 align-items-center">
                                    <div class="col-5"><input type="text" name="cond_attr[]" class="form-control form-control-sm" placeholder="department" required></div>
                                    <div class="col-5"><input type="text" name="cond_val[]" class="form-control form-control-sm" placeholder="Research" required></div>
                                    <div class="col-2 text-end"><button type="button" class="btn btn-sm btn-outline-danger remove-condition-btn d-none">&times;</button></div>
                                </div>
                            </div>
                        </div>
                        <div class="small text-secondary mb-3">
                            Attributes: <code>department</code>, <code>clearance_level</code>, <code>employment_status</code>, <code>classification_level</code>, <code>sensitivity_level</code>, <code>device_trusted</code> (1/0), <code>network_type</code>, <code>mfa_verified</code> (1/0).
                        </div>
                        <button type="submit" class="btn btn-info btn-sm w-100 text-dark fw-semibold">Save ABAC Policy</button>
                    </form>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
