<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$userId = (int) $user['id'];

$allResources = $c->resources->listAllWithOwner();
$accessible = [];
$deniedCount = 0;
foreach ($allResources as $res) {
    $eval = $c->authz->evaluate($userId, 'read', $res, null, false);
    $res['_authz'] = $eval;
    if ($eval['allowed']) {
        $accessible[] = $res;
    } else {
        $deniedCount++;
    }
}

$recentActivity = $c->db->fetchAll(
    'SELECT al.*, r.title AS resource_title
     FROM audit_logs al
     LEFT JOIN resources r ON r.id = al.resource_id
     WHERE al.user_id = ?
     ORDER BY al.id DESC LIMIT 8',
    [$userId]
);

$alerts = $c->db->fetchAll(
    'SELECT * FROM security_alerts WHERE is_resolved = 0 AND (user_id = ? OR ? = 1) ORDER BY id DESC LIMIT 5',
    [$userId, sg_has_perm($user, 'alert.manage') ? 1 : 0]
);

sg_render_header('Security Dashboard', 'dashboard', $user);
?>

<div class="row g-3 mb-4">
    <div class="col-md-6 col-xl-3">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Assigned Role(s)</div>
            <div class="fs-5 fw-bold text-info mt-1"><?= Validator::e(implode(', ', array_column($user['roles'], 'name')) ?: 'None') ?></div>
            <div class="small text-secondary mt-1"><?= count($user['permissions']) ?> effective permissions</div>
        </div>
    </div>
    <div class="col-md-6 col-xl-3">
        <div class="sg-stat-card">
            <div class="sg-stat-label">MAC Clearance Level</div>
            <div class="mt-2 fs-6"><?= sg_class_badge((int) ($user['clearance_level'] ?? 1), (string) ($user['clearance_label'] ?? 'Public')) ?></div>
            <div class="small text-secondary mt-2">Dept: <?= Validator::e($user['department'] ?? 'General') ?></div>
        </div>
    </div>
    <div class="col-md-6 col-xl-3">
        <div class="sg-stat-card">
            <div class="sg-stat-label">MFA Security Status</div>
            <div class="fs-5 fw-bold mt-1 <?= !empty($user['mfa_enabled']) ? 'text-success' : 'text-warning' ?>">
                <?= !empty($user['mfa_enabled']) ? 'TOTP Enrolled' : 'Not Enrolled' ?>
            </div>
            <div class="small text-secondary mt-1">
                <a href="security_settings.php" class="text-info text-decoration-none">Manage MFA &amp; Recovery Codes &rarr;</a>
            </div>
        </div>
    </div>
    <div class="col-md-6 col-xl-3">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Accessible Resources</div>
            <div class="sg-stat-value text-light mt-1"><?= count($accessible) ?> <span class="fs-6 text-secondary fw-normal">/ <?= count($allResources) ?></span></div>
            <div class="small text-secondary mt-1"><?= $deniedCount ?> protected by MAC/ABAC/DAC</div>
        </div>
    </div>
</div>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="sg-card mb-4">
            <div class="sg-card-header">
                <span><i class="bi bi-folder-check text-info me-2"></i>Resources Permitted in Current Context</span>
                <a href="resources.php" class="btn btn-sm btn-outline-info">View All Resources</a>
            </div>
            <div class="sg-card-body p-0">
                <?php if (empty($accessible)): ?>
                    <div class="p-4 text-secondary small">No resources match your current role, clearance, DAC grants, and ABAC session posture.</div>
                <?php else: ?>
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0 small">
                            <thead>
                                <tr><th>Title</th><th>Classification</th><th>Owner</th><th>Action</th></tr>
                            </thead>
                            <tbody>
                                <?php foreach ($accessible as $r): ?>
                                    <tr>
                                        <td>
                                            <div class="fw-semibold"><?= Validator::e($r['title']) ?></div>
                                            <div class="text-secondary"><?= Validator::e($r['department']) ?> · <?= Validator::e(ucfirst((string) $r['resource_type'])) ?></div>
                                        </td>
                                        <td><?= sg_class_badge((int) $r['classification_level'], (string) $r['classification_label']) ?></td>
                                        <td><?= Validator::e($r['owner_username']) ?></td>
                                        <td>
                                            <a href="resource_view.php?id=<?= (int) $r['id'] ?>" class="btn btn-sm btn-outline-info">Open</a>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        </div>

        <div class="sg-card">
            <div class="sg-card-header">
                <span><i class="bi bi-clock-history text-info me-2"></i>Your Recent Security Activity</span>
            </div>
            <div class="sg-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-sm table-striped align-middle mb-0 small">
                        <thead><tr><th>Time (UTC)</th><th>Event</th><th>Action</th><th>Decision</th><th>Detail</th></tr></thead>
                        <tbody>
                            <?php if (empty($recentActivity)): ?>
                                <tr><td colspan="5" class="text-center text-secondary py-3">No recent activity recorded yet.</td></tr>
                            <?php else: ?>
                                <?php foreach ($recentActivity as $act): ?>
                                    <tr>
                                        <td class="text-secondary text-nowrap"><?= Validator::e($act['created_at']) ?></td>
                                        <td><code><?= Validator::e($act['event_type']) ?></code></td>
                                        <td><?= Validator::e($act['action']) ?></td>
                                        <td>
                                            <?php $dec = (string) $act['decision']; ?>
                                            <span class="badge bg-<?= $dec === 'GRANTED' ? 'success' : ($dec === 'DENIED' ? 'danger' : 'secondary') ?>"><?= Validator::e($dec) ?></span>
                                        </td>
                                        <td class="text-secondary"><?= Validator::e($act['reason'] ?? '') ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="sg-card mb-4">
            <div class="sg-card-header">
                <span><i class="bi bi-bell text-warning me-2"></i>Security Notifications</span>
            </div>
            <div class="sg-card-body">
                <?php if (empty($alerts)): ?>
                    <div class="text-success small"><i class="bi bi-check-circle me-1"></i>No unresolved security alerts for your scope.</div>
                <?php else: ?>
                    <?php foreach ($alerts as $al): ?>
                        <div class="alert alert-<?= $al['severity'] === 'critical' ? 'danger' : 'warning' ?> small mb-2">
                            <div class="fw-bold"><?= Validator::e($al['title']) ?></div>
                            <div><?= Validator::e($al['description']) ?></div>
                            <div class="text-secondary mt-1"><?= Validator::e($al['created_at']) ?></div>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>
            </div>
        </div>

        <div class="sg-card">
            <div class="sg-card-header">
                <span><i class="bi bi-layers text-info me-2"></i>Defense-in-Depth Posture</span>
                <a href="architecture.php" class="btn btn-sm btn-outline-secondary">Full Diagram</a>
            </div>
            <div class="sg-card-body small">
                <div class="d-flex justify-content-between py-1 border-bottom border-secondary-subtle">
                    <span>Layer 1 · Entry &amp; Headers</span><span class="text-success fw-semibold">Active (CSP, XFO)</span>
                </div>
                <div class="d-flex justify-content-between py-1 border-bottom border-secondary-subtle">
                    <span>Layer 2 · Auth &amp; Rate Limiter</span><span class="text-success fw-semibold">Active (Lockout + TOTP)</span>
                </div>
                <div class="d-flex justify-content-between py-1 border-bottom border-secondary-subtle">
                    <span>Layer 3 · Central AuthZ Engine</span><span class="text-info fw-semibold">RBAC+ABAC+DAC+MAC</span>
                </div>
                <div class="d-flex justify-content-between py-1 border-bottom border-secondary-subtle">
                    <span>Layer 4 · Resource Protection</span><span class="text-success fw-semibold">Mediated Access</span>
                </div>
                <div class="d-flex justify-content-between py-1 border-bottom border-secondary-subtle">
                    <span>Layer 5 · Session &amp; CSRF</span><span class="text-success fw-semibold">Strict Cookies + PDO</span>
                </div>
                <div class="d-flex justify-content-between py-1">
                    <span>Layer 6 · Audit &amp; Telemetry</span><span class="text-success fw-semibold">Logging Active</span>
                </div>
            </div>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
