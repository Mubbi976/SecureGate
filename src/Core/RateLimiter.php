<?php
declare(strict_types=1);

namespace SecureGate\Core;

use SecureGate\Services\AuditLogger;

/**
 * Layer 2: Login Attempt Monitoring, Progressive Delay, and Account Lockout.
 */
class RateLimiter
{
    private Database $db;
    private AuditLogger $audit;
    private int $maxAttempts;
    private int $lockoutSeconds;

    public function __construct(Database $db, AuditLogger $audit, int $maxAttempts = 5, int $lockoutSeconds = 300)
    {
        $this->db = $db;
        $this->audit = $audit;
        $this->maxAttempts = $maxAttempts;
        $this->lockoutSeconds = $lockoutSeconds;
    }

    public function assertAllowed(string $identifier, ?array $userRow = null): void
    {
        $ip = SecurityHeaders::getClientIp();

        if ($userRow !== null) {
            if (($userRow['status'] ?? '') === 'suspended' || ($userRow['status'] ?? '') === 'inactive') {
                throw new AuthException('This account is disabled. Contact a Security Administrator.', 403);
            }

            if (!empty($userRow['locked_until'])) {
                $lockedUntil = strtotime((string) $userRow['locked_until'] . ' UTC');
                if ($lockedUntil !== false && $lockedUntil > time()) {
                    $remaining = $lockedUntil - time();
                    $this->audit->log(
                        'login_blocked_lockout',
                        'auth',
                        'login',
                        'DENIED',
                        (int) $userRow['id'],
                        (string) $userRow['username'],
                        null,
                        'Account temporarily locked due to repeated failed attempts.',
                        null,
                        'high'
                    );
                    throw new AuthException("Account temporarily locked due to repeated failed attempts. Retry in {$remaining} seconds.", 429);
                }
                // Auto-unlock expired temporary lockout
                if (($userRow['status'] ?? '') === 'locked') {
                    $this->db->execute(
                        "UPDATE users SET status = 'active', failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
                        [(int) $userRow['id']]
                    );
                }
            }
        }

        // IP-based window rate limit (protects against credential stuffing across nonexistent usernames)
        $ipFailures = $this->db->fetchOne(
            'SELECT COUNT(*) AS cnt FROM login_attempts
             WHERE ip_address = ? AND success = 0 AND attempted_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)',
            [$ip]
        );
        $cnt = (int) ($ipFailures['cnt'] ?? 0);
        if ($cnt >= ($this->maxAttempts * 3)) {
            $this->audit->createAlertOnce(
                $userRow ? (int) $userRow['id'] : null,
                'ip_brute_force',
                'critical',
                'High-Volume Brute Force Detected from IP',
                "IP {$ip} exceeded {$cnt} failed login attempts in 10 minutes.",
                $ip
            );
            throw new AuthException('Too many failed login attempts from this network address. Please wait before trying again.', 429);
        }
    }

    public function recordFailure(string $identifier, ?array $userRow, string $reason): int
    {
        $ip = SecurityHeaders::getClientIp();
        $ua = SecurityHeaders::getUserAgent();

        $this->db->execute(
            'INSERT INTO login_attempts (identifier, ip_address, user_agent, success, failure_reason)
             VALUES (?, ?, ?, 0, ?)',
            [substr($identifier, 0, 120), $ip, $ua, substr($reason, 0, 120)]
        );

        $attempts = 1;
        if ($userRow !== null) {
            $userId = (int) $userRow['id'];
            $attempts = ((int) $userRow['failed_login_attempts']) + 1;

            if ($attempts >= $this->maxAttempts) {
                $lockedUntil = gmdate('Y-m-d H:i:s', time() + $this->lockoutSeconds);
                $this->db->execute(
                    "UPDATE users SET failed_login_attempts = ?, status = 'locked', locked_until = ? WHERE id = ?",
                    [$attempts, $lockedUntil, $userId]
                );
                $this->audit->createAlertOnce(
                    $userId,
                    'account_lockout',
                    'high',
                    'Account Locked After Brute-Force Threshold',
                    "Account '{$userRow['username']}' locked for {$this->lockoutSeconds}s after {$attempts} failed login attempts.",
                    $ip
                );
            } else {
                $this->db->execute(
                    'UPDATE users SET failed_login_attempts = ? WHERE id = ?',
                    [$attempts, $userId]
                );
            }
        }

        $this->audit->log(
            'login_failed',
            'auth',
            'login',
            'DENIED',
            $userRow ? (int) $userRow['id'] : null,
            $userRow['username'] ?? substr($identifier, 0, 50),
            null,
            $reason,
            null,
            $attempts >= $this->maxAttempts ? 'high' : 'medium'
        );

        return $attempts;
    }

    public function recordSuccess(array $userRow): void
    {
        $ip = SecurityHeaders::getClientIp();
        $ua = SecurityHeaders::getUserAgent();
        $userId = (int) $userRow['id'];

        $this->db->execute(
            'INSERT INTO login_attempts (identifier, ip_address, user_agent, success, failure_reason)
             VALUES (?, ?, ?, 1, NULL)',
            [$userRow['username'], $ip, $ua]
        );

        $this->db->execute(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, status = IF(status='locked','active',status),
             last_login_at = UTC_TIMESTAMP(), last_login_ip = ? WHERE id = ?",
            [$ip, $userId]
        );
    }

    public function getProgressiveDelaySeconds(int $failedAttempts): int
    {
        if ($failedAttempts <= 1) {
            return 0;
        }
        return min(8, (int) pow(2, $failedAttempts - 2));
    }
}
