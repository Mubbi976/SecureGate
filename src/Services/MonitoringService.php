<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\Database;

/**
 * Layer 6: Security Monitoring, Metrics & Telemetry Service.
 */
class MonitoringService
{
    private Database $db;

    public function __construct(Database $db)
    {
        $this->db = $db;
    }

    public function getDashboardStats(): array
    {
        $totalUsers = (int) ($this->db->fetchOne('SELECT COUNT(*) AS c FROM users')['c'] ?? 0);
        $totalResources = (int) ($this->db->fetchOne('SELECT COUNT(*) AS c FROM resources')['c'] ?? 0);
        $mfaEnabledUsers = (int) ($this->db->fetchOne('SELECT COUNT(*) AS c FROM mfa_settings WHERE is_enabled = 1')['c'] ?? 0);
        $mfaRate = $totalUsers > 0 ? round(($mfaEnabledUsers / $totalUsers) * 100, 1) : 0.0;

        $failedLogins24h = (int) ($this->db->fetchOne(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE event_type = 'login_failed' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)"
        )['c'] ?? 0);

        $deniedAccess24h = (int) ($this->db->fetchOne(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE category = 'authz' AND decision = 'DENIED' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)"
        )['c'] ?? 0);

        $grantedAccess24h = (int) ($this->db->fetchOne(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE category = 'authz' AND decision = 'GRANTED' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)"
        )['c'] ?? 0);

        $openAlerts = (int) ($this->db->fetchOne('SELECT COUNT(*) AS c FROM security_alerts WHERE is_resolved = 0')['c'] ?? 0);

        return [
            'total_users'        => $totalUsers,
            'total_resources'    => $totalResources,
            'mfa_enabled_users'  => $mfaEnabledUsers,
            'mfa_completion_pct' => $mfaRate,
            'failed_logins_24h'  => $failedLogins24h,
            'denied_access_24h'  => $deniedAccess24h,
            'granted_access_24h' => $grantedAccess24h,
            'open_alerts'        => $openAlerts,
        ];
    }

    public function getChartData(): array
    {
        $decisionCounts = $this->db->fetchAll(
            "SELECT decision, COUNT(*) AS total FROM audit_logs GROUP BY decision"
        );

        $classificationCounts = $this->db->fetchAll(
            "SELECT classification_label, COUNT(*) AS total FROM resources GROUP BY classification_level, classification_label ORDER BY classification_level ASC"
        );

        $categoryCounts = $this->db->fetchAll(
            "SELECT category, COUNT(*) AS total FROM audit_logs GROUP BY category ORDER BY total DESC"
        );

        $severityCounts = $this->db->fetchAll(
            "SELECT severity, COUNT(*) AS total FROM audit_logs GROUP BY severity"
        );

        return [
            'decisions'       => $decisionCounts,
            'classifications' => $classificationCounts,
            'categories'      => $categoryCounts,
            'severities'      => $severityCounts,
        ];
    }

    public function getAuditLogs(array $filters = [], int $limit = 100): array
    {
        $where = ['1=1'];
        $params = [];

        if (!empty($filters['username'])) {
            $where[] = 'al.username LIKE ?';
            $params[] = '%' . $filters['username'] . '%';
        }
        if (!empty($filters['category'])) {
            $where[] = 'al.category = ?';
            $params[] = $filters['category'];
        }
        if (!empty($filters['decision'])) {
            $where[] = 'al.decision = ?';
            $params[] = $filters['decision'];
        }
        if (!empty($filters['severity'])) {
            $where[] = 'al.severity = ?';
            $params[] = $filters['severity'];
        }
        if (!empty($filters['date_from'])) {
            $where[] = 'DATE(al.created_at) >= ?';
            $params[] = $filters['date_from'];
        }
        if (!empty($filters['date_to'])) {
            $where[] = 'DATE(al.created_at) <= ?';
            $params[] = $filters['date_to'];
        }

        $sql = 'SELECT al.*, r.title AS resource_title
                FROM audit_logs al
                LEFT JOIN resources r ON r.id = al.resource_id
                WHERE ' . implode(' AND ', $where) . '
                ORDER BY al.id DESC
                LIMIT ' . max(1, min(500, $limit));

        return $this->db->fetchAll($sql, $params);
    }

    public function getAlerts(bool $onlyOpen = false): array
    {
        $sql = 'SELECT sa.*, u.username FROM security_alerts sa LEFT JOIN users u ON u.id = sa.user_id';
        if ($onlyOpen) {
            $sql .= ' WHERE sa.is_resolved = 0';
        }
        $sql .= ' ORDER BY sa.is_resolved ASC, sa.id DESC LIMIT 100';
        return $this->db->fetchAll($sql);
    }

    public function resolveAlert(int $alertId, int $actorUserId): void
    {
        $this->db->execute(
            'UPDATE security_alerts SET is_resolved = 1, resolved_by = ?, resolved_at = UTC_TIMESTAMP() WHERE id = ?',
            [$actorUserId, $alertId]
        );
    }
}
