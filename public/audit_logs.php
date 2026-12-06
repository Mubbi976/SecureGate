<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

use SecureGate\Core\Csrf;
use SecureGate\Core\Validator;

$user = sg_require_auth();
$c = sg_container();
$actorId = (int) $user['id'];

if (!sg_has_perm($user, 'audit.view')) {
    http_response_code(403);
    sg_set_flash('danger', 'RBAC Denied: Missing audit.view permission.');
    sg_redirect('dashboard.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['op'] ?? '') === 'resolve_alert') {
    try {
        sg_handle_post_csrf();
        $c->authz->authorizeOrFail($actorId, 'alert.manage');
        $c->monitoring->resolveAlert((int) $_POST['alert_id'], $actorId);
        sg_set_flash('success', 'Security alert marked as resolved.');
        sg_redirect('audit_logs.php');
    } catch (\Throwable $e) {
        sg_set_flash('danger', sg_safe_error_message($e));
        sg_redirect('audit_logs.php');
    }
}

$filters = [
    'username'  => trim((string) ($_GET['username'] ?? '')),
    'category'  => trim((string) ($_GET['category'] ?? '')),
    'decision'  => trim((string) ($_GET['decision'] ?? '')),
    'severity'  => trim((string) ($_GET['severity'] ?? '')),
    'date_from' => trim((string) ($_GET['date_from'] ?? '')),
    'date_to'   => trim((string) ($_GET['date_to'] ?? '')),
];

$stats = $c->monitoring->getDashboardStats();
$charts = $c->monitoring->getChartData();
$logs = $c->monitoring->getAuditLogs($filters, 150);
$alerts = $c->monitoring->getAlerts(false);

$decLabels = array_column($charts['decisions'], 'decision');
$decVals = array_map('intval', array_column($charts['decisions'], 'total'));

$clsLabels = array_column($charts['classifications'], 'classification_label');
$clsVals = array_map('intval', array_column($charts['classifications'], 'total'));

$catLabels = array_column($charts['categories'], 'category');
$catVals = array_map('intval', array_column($charts['categories'], 'total'));

sg_render_header('Security Audit & Monitoring Dashboard', 'audit', $user);
?>

<div class="row g-3 mb-4">
    <div class="col-6 col-xl-2">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Failed Logins (24h)</div>
            <div class="sg-stat-value text-warning mt-1"><?= (int) $stats['failed_logins_24h'] ?></div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Access Denied (24h)</div>
            <div class="sg-stat-value text-danger mt-1"><?= (int) $stats['denied_access_24h'] ?></div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Access Granted (24h)</div>
            <div class="sg-stat-value text-success mt-1"><?= (int) $stats['granted_access_24h'] ?></div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Open Alerts</div>
            <div class="sg-stat-value text-danger mt-1"><?= (int) $stats['open_alerts'] ?></div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="sg-stat-card">
            <div class="sg-stat-label">MFA Adoption</div>
            <div class="sg-stat-value text-info mt-1"><?= Validator::e($stats['mfa_completion_pct']) ?>%</div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="sg-stat-card">
            <div class="sg-stat-label">Protected Resources</div>
            <div class="sg-stat-value text-light mt-1"><?= (int) $stats['total_resources'] ?></div>
        </div>
    </div>
</div>

<!-- Chart.js Telemetry -->
<div class="row g-4 mb-4">
    <div class="col-md-4">
        <div class="sg-card h-100">
            <div class="sg-card-header"><span>Decisions Distribution</span></div>
            <div class="sg-card-body" style="height:240px;">
                <canvas data-chart-type="doughnut"
                        data-chart-title="Events"
                        data-chart-labels="<?= Validator::e(json_encode($decLabels)) ?>"
                        data-chart-values="<?= Validator::e(json_encode($decVals)) ?>"
                        data-chart-colors='["#10b981","#ef4444","#38bdf8","#f59e0b"]'></canvas>
            </div>
        </div>
    </div>
    <div class="col-md-4">
        <div class="sg-card h-100">
            <div class="sg-card-header"><span>Resources by MAC Level</span></div>
            <div class="sg-card-body" style="height:240px;">
                <canvas data-chart-type="bar"
                        data-chart-title="Resources"
                        data-chart-labels="<?= Validator::e(json_encode($clsLabels)) ?>"
                        data-chart-values="<?= Validator::e(json_encode($clsVals)) ?>"
                        data-chart-colors='["#10b981","#3b82f6","#f59e0b","#ef4444","#a855f7"]'></canvas>
            </div>
        </div>
    </div>
    <div class="col-md-4">
        <div class="sg-card h-100">
            <div class="sg-card-header"><span>Audit Events by Category</span></div>
            <div class="sg-card-body" style="height:240px;">
                <canvas data-chart-type="bar"
                        data-chart-title="Count"
                        data-chart-labels="<?= Validator::e(json_encode($catLabels)) ?>"
                        data-chart-values="<?= Validator::e(json_encode($catVals)) ?>"
                        data-chart-colors='["#38bdf8","#a855f7","#10b981","#f59e0b","#ef4444","#64748b"]'></canvas>
            </div>
        </div>
    </div>
</div>

<!-- Security Alerts -->
<div class="sg-card mb-4">
    <div class="sg-card-header"><span><i class="bi bi-exclamation-triangle text-danger me-2"></i>Suspicious Activity &amp; Security Alerts</span></div>
    <div class="sg-card-body p-0">
        <table class="table table-sm align-middle mb-0 small">
            <thead><tr><th>Severity</th><th>Title</th><th>User</th><th>Description</th><th>IP</th><th>Status</th><th></th></tr></thead>
            <tbody>
                <?php if (empty($alerts)): ?>
                    <tr><td colspan="7" class="text-center text-secondary py-3">No security alerts triggered.</td></tr>
                <?php else: ?>
                    <?php foreach ($alerts as $al): ?>
                        <tr>
                            <td><span class="badge bg-<?= $al['severity'] === 'critical' ? 'danger' : 'warning' ?>"><?= Validator::e(strtoupper((string) $al['severity'])) ?></span></td>
                            <td class="fw-semibold"><?= Validator::e($al['title']) ?></td>
                            <td><?= Validator::e($al['username'] ?? 'N/A') ?></td>
                            <td class="text-secondary"><?= Validator::e($al['description']) ?></td>
                            <td><code><?= Validator::e($al['source_ip']) ?></code></td>
                            <td><?= $al['is_resolved'] ? '<span class="badge bg-success">Resolved</span>' : '<span class="badge bg-danger">Open</span>' ?></td>
                            <td>
                                <?php if (!$al['is_resolved'] && sg_has_perm($user, 'alert.manage')): ?>
                                    <form method="post" action="audit_logs.php">
                                        <?= Csrf::field($c->session) ?>
                                        <input type="hidden" name="op" value="resolve_alert">
                                        <input type="hidden" name="alert_id" value="<?= (int) $al['id'] ?>">
                                        <button type="submit" class="btn btn-sm btn-outline-success">Resolve</button>
                                    </form>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Filterable Audit Log -->
<div class="sg-card">
    <div class="sg-card-header"><span><i class="bi bi-journal-text text-info me-2"></i>Audit Trail</span></div>
    <div class="sg-card-body">
        <form method="get" action="audit_logs.php" class="row g-2 mb-3">
            <div class="col-md-2"><input type="text" name="username" class="form-control form-control-sm" placeholder="Username" value="<?= Validator::e($filters['username']) ?>"></div>
            <div class="col-md-2">
                <select name="category" class="form-select form-select-sm">
                    <option value="">All Categories</option>
                    <?php foreach (['auth', 'mfa', 'authz', 'resource', 'admin', 'policy', 'security'] as $cat): ?>
                        <option value="<?= $cat ?>" <?= $filters['category'] === $cat ? 'selected' : '' ?>><?= Validator::e($cat) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-2">
                <select name="decision" class="form-select form-select-sm">
                    <option value="">All Decisions</option>
                    <?php foreach (['GRANTED', 'DENIED', 'INFO', 'WARNING'] as $dec): ?>
                        <option value="<?= $dec ?>" <?= $filters['decision'] === $dec ? 'selected' : '' ?>><?= Validator::e($dec) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-2">
                <select name="severity" class="form-select form-select-sm">
                    <option value="">All Severities</option>
                    <?php foreach (['low', 'medium', 'high', 'critical'] as $sev): ?>
                        <option value="<?= $sev ?>" <?= $filters['severity'] === $sev ? 'selected' : '' ?>><?= Validator::e($sev) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-2"><input type="date" name="date_from" class="form-control form-control-sm" value="<?= Validator::e($filters['date_from']) ?>"></div>
            <div class="col-md-2 d-flex gap-1">
                <button type="submit" class="btn btn-info btn-sm text-dark fw-semibold flex-grow-1">Filter</button>
                <a href="audit_logs.php" class="btn btn-outline-secondary btn-sm">Reset</a>
            </div>
        </form>

        <div class="table-responsive">
            <table class="table table-sm table-striped align-middle mb-0 small">
                <thead>
                    <tr><th>Time (UTC)</th><th>User</th><th>Category</th><th>Event</th><th>Decision</th><th>Severity</th><th>Reason / Summary</th></tr>
                </thead>
                <tbody>
                    <?php foreach ($logs as $log): ?>
                        <tr>
                            <td class="text-nowrap text-secondary"><?= Validator::e($log['created_at']) ?></td>
                            <td><code><?= Validator::e($log['username'] ?? 'anonymous') ?></code></td>
                            <td><?= Validator::e($log['category']) ?></td>
                            <td><code><?= Validator::e($log['event_type']) ?></code></td>
                            <td><span class="badge bg-<?= $log['decision'] === 'GRANTED' ? 'success' : ($log['decision'] === 'DENIED' ? 'danger' : 'secondary') ?>"><?= Validator::e($log['decision']) ?></span></td>
                            <td><span class="badge bg-<?= $log['severity'] === 'critical' ? 'danger' : ($log['severity'] === 'high' ? 'warning' : 'secondary') ?>"><?= Validator::e($log['severity']) ?></span></td>
                            <td>
                                <div><?= Validator::e($log['reason'] ?? '') ?></div>
                                <?php if (!empty($log['policy_summary'])): ?>
                                    <div class="text-secondary" style="font-size:0.72rem;"><?= Validator::e($log['policy_summary']) ?></div>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<?php sg_render_footer(); ?>
