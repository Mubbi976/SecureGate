<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\Database;
use SecureGate\Core\SecurityHeaders;

/**
 * Layer 6: Centralized Security Audit Logging & Suspicious Alert Generation.
 */
class AuditLogger
{
    private Database $db;

    public function __construct(Database $db)
    {
        $this->db = $db;
    }

    public function log(
        string $eventType,
        string $category,
        string $action,
        string $decision = 'INFO',
        ?int $userId = null,
        ?string $username = null,
        ?int $resourceId = null,
        ?string $reason = null,
        ?string $policySummary = null,
        string $severity = 'low'
    ): void {
        if ($username === null && $userId !== null) {
            $userRow = $this->db->fetchOne('SELECT username FROM users WHERE id = ?', [$userId]);
            $username = $userRow['username'] ?? null;
        }

        $this->db->execute(
            'INSERT INTO audit_logs
             (user_id, username, event_type, category, action, resource_id, decision, reason, policy_summary, ip_address, user_agent, severity)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $userId,
                $username,
                substr($eventType, 0, 80),
                $category,
                substr($action, 0, 80),
                $resourceId,
                $decision,
                $reason !== null ? substr($reason, 0, 255) : null,
                $policySummary,
                SecurityHeaders::getClientIp(),
                SecurityHeaders::getUserAgent(),
                $severity,
            ]
        );

        // Suspicious activity correlation: 3+ DENIED authz decisions in 5 minutes triggers an alert
        if ($decision === 'DENIED' && $category === 'authz' && $userId !== null) {
            $recentDenials = $this->db->fetchOne(
                "SELECT COUNT(*) AS cnt FROM audit_logs
                 WHERE user_id = ? AND category = 'authz' AND decision = 'DENIED'
                 AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 5 MINUTE)",
                [$userId]
            );
            if ((int) ($recentDenials['cnt'] ?? 0) >= 3) {
                $this->createAlertOnce(
                    $userId,
                    'repeated_access_denials',
                    'high',
                    'Repeated Unauthorized Access Attempts',
                    "User '{$username}' triggered multiple authorization denials within 5 minutes.",
                    SecurityHeaders::getClientIp()
                );
            }
        }
    }

    public function createAlert(
        ?int $userId,
        string $alertType,
        string $severity,
        string $title,
        string $description,
        ?string $sourceIp = null
    ): void {
        $this->db->execute(
            'INSERT INTO security_alerts (user_id, alert_type, severity, title, description, source_ip)
             VALUES (?, ?, ?, ?, ?, ?)',
            [
                $userId,
                substr($alertType, 0, 80),
                in_array($severity, ['medium', 'high', 'critical'], true) ? $severity : 'high',
                substr($title, 0, 160),
                $description,
                $sourceIp ?? SecurityHeaders::getClientIp(),
            ]
        );
    }

    public function createAlertOnce(
        ?int $userId,
        string $alertType,
        string $severity,
        string $title,
        string $description,
        ?string $sourceIp = null
    ): void {
        $existing = $this->db->fetchOne(
            'SELECT id FROM security_alerts
             WHERE alert_type = ? AND COALESCE(user_id, 0) = COALESCE(?, 0)
               AND is_resolved = 0 AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)',
            [$alertType, $userId]
        );
        if ($existing === null) {
            $this->createAlert($userId, $alertType, $severity, $title, $description, $sourceIp);
        }
    }
}
