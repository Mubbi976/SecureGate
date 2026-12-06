<?php
declare(strict_types=1);

namespace SecureGate\Core;

/**
 * Layer 5: Secure Server-Tracked Session Management.
 * Supports both web requests (PHP sessions) and CLI/test simulation.
 */
class SessionManager
{
    private Database $db;
    private array $config;
    private bool $cliMode;
    private array $memoryStore = [];
    private string $sessionId;

    public function __construct(Database $db, array $sessionConfig, bool $cliMode = false)
    {
        $this->db = $db;
        $this->config = $sessionConfig;
        $this->cliMode = $cliMode || (PHP_SAPI === 'cli');

        if ($this->cliMode) {
            $this->sessionId = bin2hex(random_bytes(16));
            return;
        }

        if (session_status() === PHP_SESSION_NONE) {
            $secure = ($this->config['enforce_https'] ?? false) || SecurityHeaders::isHttps();
            session_name((string) ($this->config['name'] ?? 'SECUREGATE_SID'));
            session_set_cookie_params([
                'lifetime' => 0,
                'path'     => '/',
                'domain'   => '',
                'secure'   => $secure,
                'httponly' => (bool) ($this->config['cookie_httponly'] ?? true),
                'samesite' => (string) ($this->config['cookie_samesite'] ?? 'Strict'),
            ]);
            ini_set('session.use_strict_mode', '1');
            ini_set('session.use_only_cookies', '1');
            session_start();
        }
        $this->sessionId = session_id();
        $this->enforceTimeoutsAndValidity();
    }

    public function getSessionId(): string
    {
        return $this->sessionId;
    }

    public function getSessionIdHash(): string
    {
        return hash('sha256', $this->sessionId);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $store = $this->cliMode ? $this->memoryStore : $_SESSION;
        return $store[$key] ?? $default;
    }

    public function set(string $key, mixed $value): void
    {
        if ($this->cliMode) {
            $this->memoryStore[$key] = $value;
        } else {
            $_SESSION[$key] = $value;
        }
    }

    public function remove(string $key): void
    {
        if ($this->cliMode) {
            unset($this->memoryStore[$key]);
        } else {
            unset($_SESSION[$key]);
        }
    }

    public function regenerate(): void
    {
        $oldHash = $this->getSessionIdHash();
        if ($this->cliMode) {
            $this->sessionId = bin2hex(random_bytes(16));
        } else {
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
                $this->sessionId = session_id();
            }
        }
        $newHash = $this->getSessionIdHash();
        $this->db->execute(
            'UPDATE user_sessions SET session_id_hash = ? WHERE session_id_hash = ? AND revoked_at IS NULL',
            [$newHash, $oldHash]
        );
    }

    public function establishAuthenticatedSession(int $userId, array $envContext = [], bool $mfaVerified = false): void
    {
        // Regenerate ID before binding user to prevent session fixation
        if ($this->cliMode) {
            $this->sessionId = bin2hex(random_bytes(16));
        } elseif (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
            $this->sessionId = session_id();
        }

        $now = time();
        $absTimeout = (int) ($this->config['absolute_timeout'] ?? 28800);
        $expiresAt = gmdate('Y-m-d H:i:s', $now + $absTimeout);

        $deviceTrusted = isset($envContext['device_trusted']) ? ((bool) $envContext['device_trusted'] ? 1 : 0) : 1;
        $requestedNetworkType = $envContext['network_type'] ?? 'corporate';
        $networkType = in_array($requestedNetworkType, ['corporate', 'vpn', 'external'], true)
            ? $requestedNetworkType
            : 'corporate';

        $this->set('user_id', $userId);
        $this->set('auth_stage', $mfaVerified ? 'authenticated' : 'mfa_pending');
        $this->set('mfa_verified', $mfaVerified);
        $this->set('device_trusted', (bool) $deviceTrusted);
        $this->set('network_type', $networkType);
        $this->set('created_at', $now);
        $this->set('last_activity', $now);

        $this->db->execute(
            'INSERT INTO user_sessions (session_id_hash, user_id, ip_address, user_agent, device_trusted, network_type, mfa_verified, mfa_verified_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $this->getSessionIdHash(),
                $userId,
                SecurityHeaders::getClientIp(),
                SecurityHeaders::getUserAgent(),
                $deviceTrusted,
                $networkType,
                $mfaVerified ? 1 : 0,
                $mfaVerified ? gmdate('Y-m-d H:i:s') : null,
                $expiresAt,
            ]
        );
    }

    public function markMfaVerified(): void
    {
        $this->set('auth_stage', 'authenticated');
        $this->set('mfa_verified', true);
        $this->db->execute(
            'UPDATE user_sessions SET mfa_verified = 1, mfa_verified_at = UTC_TIMESTAMP() WHERE session_id_hash = ? AND revoked_at IS NULL',
            [$this->getSessionIdHash()]
        );
    }

    public function updateEnvironmentContext(bool $deviceTrusted, string $networkType): void
    {
        if (!in_array($networkType, ['corporate', 'vpn', 'external'], true)) {
            $networkType = 'corporate';
        }
        $this->set('device_trusted', $deviceTrusted);
        $this->set('network_type', $networkType);
        $this->db->execute(
            'UPDATE user_sessions SET device_trusted = ?, network_type = ? WHERE session_id_hash = ? AND revoked_at IS NULL',
            [$deviceTrusted ? 1 : 0, $networkType, $this->getSessionIdHash()]
        );
    }

    public function isAuthenticated(): bool
    {
        return (int) $this->get('user_id', 0) > 0 && $this->get('auth_stage') === 'authenticated';
    }

    public function isMfaPending(): bool
    {
        return (int) $this->get('user_id', 0) > 0 && in_array($this->get('auth_stage'), ['mfa_pending', 'mfa_enroll_required'], true);
    }

    public function getUserId(): ?int
    {
        $id = (int) $this->get('user_id', 0);
        return $id > 0 ? $id : null;
    }

    public function getEnvironmentContext(): array
    {
        return [
            'device_trusted' => (bool) $this->get('device_trusted', true),
            'network_type'   => (string) $this->get('network_type', 'corporate'),
            'mfa_verified'   => (bool) $this->get('mfa_verified', false),
            'access_hour'    => (int) gmdate('G'),
            'ip_address'     => SecurityHeaders::getClientIp(),
            'authenticated'  => $this->isAuthenticated(),
        ];
    }

    public function revokeUserSessions(int $userId, ?string $exceptSessionHash = null): void
    {
        if ($exceptSessionHash !== null) {
            $this->db->execute(
                'UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE user_id = ? AND session_id_hash <> ? AND revoked_at IS NULL',
                [$userId, $exceptSessionHash]
            );
        } else {
            $this->db->execute(
                'UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE user_id = ? AND revoked_at IS NULL',
                [$userId]
            );
        }
    }

    public function destroy(): void
    {
        $hash = $this->getSessionIdHash();
        $this->db->execute(
            'UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE session_id_hash = ? AND revoked_at IS NULL',
            [$hash]
        );

        if ($this->cliMode) {
            $this->memoryStore = [];
            return;
        }

        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    private function enforceTimeoutsAndValidity(): void
    {
        $userId = (int) ($_SESSION['user_id'] ?? 0);
        if ($userId <= 0) {
            return;
        }

        $now = time();
        $idleTimeout = (int) ($this->config['idle_timeout'] ?? 1800);
        $absTimeout = (int) ($this->config['absolute_timeout'] ?? 28800);
        $lastActivity = (int) ($_SESSION['last_activity'] ?? $now);
        $createdAt = (int) ($_SESSION['created_at'] ?? $now);

        if (($now - $lastActivity) > $idleTimeout || ($now - $createdAt) > $absTimeout) {
            $this->destroy();
            return;
        }

        $row = $this->db->fetchOne(
            'SELECT id, revoked_at, expires_at FROM user_sessions WHERE session_id_hash = ?',
            [$this->getSessionIdHash()]
        );

        if ($row === null || $row['revoked_at'] !== null || strtotime((string) $row['expires_at']) <= $now) {
            $this->destroy();
            return;
        }

        $_SESSION['last_activity'] = $now;
        $this->db->execute(
            'UPDATE user_sessions SET last_activity_at = UTC_TIMESTAMP() WHERE id = ?',
            [(int) $row['id']]
        );
    }
}
