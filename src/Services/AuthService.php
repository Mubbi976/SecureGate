<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\AuthException;
use SecureGate\Core\Database;
use SecureGate\Core\RateLimiter;
use SecureGate\Core\SessionManager;
use SecureGate\Core\ValidationException;
use SecureGate\Core\Validator;

/**
 * Layer 2: Authentication & Multi-Factor Authentication Orchestrator.
 */
class AuthService
{
    private Database $db;
    private SessionManager $session;
    private RateLimiter $rateLimiter;
    private TotpService $totp;
    private AuditLogger $audit;
    private array $securityConfig;

    public function __construct(
        Database $db,
        SessionManager $session,
        RateLimiter $rateLimiter,
        TotpService $totp,
        AuditLogger $audit,
        array $securityConfig
    ) {
        $this->db = $db;
        $this->session = $session;
        $this->rateLimiter = $rateLimiter;
        $this->totp = $totp;
        $this->audit = $audit;
        $this->securityConfig = $securityConfig;
    }

    public function hashPassword(string $password): string
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return password_hash($password, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536,
                'time_cost'   => 4,
                'threads'     => 1,
            ]);
        }
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }

    public function getSystemSetting(string $key, string $default = '0'): string
    {
        $row = $this->db->fetchOne('SELECT setting_value FROM system_settings WHERE setting_key = ?', [$key]);
        return $row !== null ? (string) $row['setting_value'] : $default;
    }

    public function login(string $identifier, string $password, array $envContext = []): array
    {
        $identifier = trim($identifier);
        if ($identifier === '' || $password === '') {
            throw new ValidationException('Username/email and password are required.');
        }

        $user = $this->db->fetchOne(
            'SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1',
            [$identifier, strtolower($identifier)]
        );

        $this->rateLimiter->assertAllowed($identifier, $user);

        if ($user === null || !password_verify($password, (string) $user['password_hash'])) {
            $attempts = $this->rateLimiter->recordFailure($identifier, $user, 'Invalid credentials');
            $delay = $this->rateLimiter->getProgressiveDelaySeconds($attempts);
            if ($delay > 0 && PHP_SAPI !== 'cli') {
                sleep(min($delay, 3));
            }
            throw new AuthException('Invalid username/email or password.', 401);
        }

        // Upgrade legacy password hash transparently if needed
        $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
        if (password_needs_rehash((string) $user['password_hash'], $algo)) {
            $this->db->execute(
                'UPDATE users SET password_hash = ? WHERE id = ?',
                [$this->hashPassword($password), (int) $user['id']]
            );
        }

        $this->rateLimiter->recordSuccess($user);
        $userId = (int) $user['id'];

        $mfaRow = $this->db->fetchOne('SELECT * FROM mfa_settings WHERE user_id = ?', [$userId]);
        $mfaEnabled = (bool) ($mfaRow['is_enabled'] ?? false);
        $mfaRequired = (bool) ($mfaRow['is_required'] ?? false) || $this->isMfaMandatoryForUser($userId);

        if ($mfaEnabled) {
            $this->session->establishAuthenticatedSession($userId, $envContext, false);
            $this->session->set('auth_stage', 'mfa_pending');
            $this->audit->log('login_primary_ok_mfa_pending', 'auth', 'login', 'INFO', $userId, (string) $user['username'], null, 'Primary authentication succeeded; awaiting TOTP verification.');
            return ['status' => 'mfa_required', 'user_id' => $userId];
        }

        if ($mfaRequired) {
            $this->session->establishAuthenticatedSession($userId, $envContext, false);
            $this->session->set('auth_stage', 'mfa_enroll_required');
            $this->audit->log('login_primary_ok_mfa_enroll_required', 'mfa', 'login', 'INFO', $userId, (string) $user['username'], null, 'Mandatory MFA enrollment required before access.');
            return ['status' => 'mfa_enroll_required', 'user_id' => $userId];
        }

        $this->session->establishAuthenticatedSession($userId, $envContext, false);
        $this->session->set('auth_stage', 'authenticated');
        $this->audit->log('login_success', 'auth', 'login', 'GRANTED', $userId, (string) $user['username'], null, 'Authenticated without MFA (not required for current role).');
        return ['status' => 'authenticated', 'user_id' => $userId];
    }

    public function verifyMfa(int $userId, string $code, bool $isRecoveryCode = false): bool
    {
        $mfa = $this->db->fetchOne('SELECT * FROM mfa_settings WHERE user_id = ? AND is_enabled = 1', [$userId]);
        $user = $this->db->fetchOne('SELECT id, username FROM users WHERE id = ?', [$userId]);
        if ($mfa === null || $user === null) {
            throw new AuthException('MFA is not configured for this account.', 400);
        }

        $verified = false;
        if ($isRecoveryCode) {
            $cleanCode = strtoupper(trim($code));
            $codes = $this->db->fetchAll('SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND is_used = 0', [$userId]);
            foreach ($codes as $rc) {
                if (password_verify($cleanCode, (string) $rc['code_hash'])) {
                    $this->db->execute('UPDATE recovery_codes SET is_used = 1, used_at = UTC_TIMESTAMP() WHERE id = ?', [(int) $rc['id']]);
                    $verified = true;
                    break;
                }
            }
        } else {
            if (empty($mfa['secret_encrypted']) || empty($mfa['secret_iv']) || empty($mfa['secret_tag'])) {
                throw new AuthException('MFA secret is missing. Contact an administrator for reset.', 500);
            }
            $secret = $this->totp->decryptSecret((string) $mfa['secret_encrypted'], (string) $mfa['secret_iv'], (string) $mfa['secret_tag']);
            $verified = $this->totp->verifyCode($secret, $code);
        }

        if (!$verified) {
            $this->audit->log(
                'mfa_failed',
                'mfa',
                $isRecoveryCode ? 'verify_recovery' : 'verify_totp',
                'DENIED',
                $userId,
                (string) $user['username'],
                null,
                'Invalid MFA verification code.',
                null,
                'high'
            );
            $recentMfaFail = $this->db->fetchOne(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE user_id = ? AND event_type = 'mfa_failed' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)",
                [$userId]
            );
            if ((int) ($recentMfaFail['cnt'] ?? 0) >= 3) {
                $this->audit->createAlertOnce(
                    $userId,
                    'mfa_brute_force',
                    'critical',
                    'Repeated MFA Verification Failures',
                    "User '{$user['username']}' failed MFA verification 3+ times in 10 minutes."
                );
            }
            return false;
        }

        $this->db->execute('UPDATE mfa_settings SET last_verified_at = UTC_TIMESTAMP() WHERE user_id = ?', [$userId]);
        $this->session->markMfaVerified();
        $this->session->regenerate();

        $this->audit->log(
            'mfa_verified',
            'mfa',
            $isRecoveryCode ? 'verify_recovery' : 'verify_totp',
            'GRANTED',
            $userId,
            (string) $user['username'],
            null,
            $isRecoveryCode ? 'Verified using single-use recovery code.' : 'Verified using RFC 6238 TOTP code.'
        );
        return true;
    }

    public function beginMfaEnrollment(int $userId): array
    {
        $user = $this->db->fetchOne('SELECT id, username, email FROM users WHERE id = ?', [$userId]);
        if ($user === null) {
            throw new AuthException('User not found.', 404);
        }

        $secret = $this->totp->generateSecret(20);
        $this->session->set('pending_mfa_secret', $secret);
        $otpAuthUri = $this->totp->getOtpAuthUri((string) $user['email'], $secret);

        return [
            'secret'      => $secret,
            'otpauth_uri' => $otpAuthUri,
        ];
    }

    public function confirmMfaEnrollment(int $userId, string $totpCode, ?string $explicitSecret = null): array
    {
        $secret = $explicitSecret ?? (string) $this->session->get('pending_mfa_secret', '');
        if ($secret === '') {
            throw new ValidationException('MFA enrollment session expired. Generate a new secret first.');
        }

        if (!$this->totp->verifyCode($secret, $totpCode)) {
            $this->audit->log('mfa_enroll_failed', 'mfa', 'enroll', 'DENIED', $userId, null, null, 'Initial TOTP code did not match.', null, 'medium');
            throw new AuthException('Verification code did not match your authenticator app. Check device clock and try again.', 400);
        }

        $encrypted = $this->totp->encryptSecret($secret);
        $recoveryCount = (int) ($this->securityConfig['mfa']['recovery_code_count'] ?? 8);
        $recovery = $this->totp->generateRecoveryCodes($recoveryCount, fn(string $c) => $this->hashPassword($c));

        $this->db->beginTransaction();
        try {
            $this->db->execute(
                'INSERT INTO mfa_settings (user_id, is_enabled, secret_encrypted, secret_iv, secret_tag, enrolled_at, last_verified_at)
                 VALUES (?, 1, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE
                   is_enabled = 1,
                   secret_encrypted = VALUES(secret_encrypted),
                   secret_iv = VALUES(secret_iv),
                   secret_tag = VALUES(secret_tag),
                   enrolled_at = UTC_TIMESTAMP(),
                   last_verified_at = UTC_TIMESTAMP()',
                [$userId, $encrypted['ciphertext'], $encrypted['iv'], $encrypted['tag']]
            );

            $this->db->execute('DELETE FROM recovery_codes WHERE user_id = ?', [$userId]);
            foreach ($recovery['hashes'] as $hash) {
                $this->db->execute('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)', [$userId, $hash]);
            }
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }

        $this->session->remove('pending_mfa_secret');
        $this->session->markMfaVerified();

        $this->audit->log('mfa_enrolled', 'mfa', 'enroll', 'GRANTED', $userId, null, null, 'TOTP MFA enrolled and recovery codes generated.');
        return $recovery['plain'];
    }

    public function resetMfa(int $targetUserId, int $actorUserId): void
    {
        $this->db->beginTransaction();
        try {
            $this->db->execute(
                'UPDATE mfa_settings SET is_enabled = 0, secret_encrypted = NULL, secret_iv = NULL, secret_tag = NULL, enrolled_at = NULL WHERE user_id = ?',
                [$targetUserId]
            );
            $this->db->execute('DELETE FROM recovery_codes WHERE user_id = ?', [$targetUserId]);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }

        // Force target user re-authentication on active sessions if reset by admin
        if ($targetUserId !== $actorUserId) {
            $this->session->revokeUserSessions($targetUserId);
        } else {
            $this->session->set('mfa_verified', false);
        }

        $this->audit->log('mfa_reset', 'mfa', 'reset', 'INFO', $actorUserId, null, null, "MFA disabled/reset for user ID {$targetUserId}.", null, 'medium');
    }

    public function register(array $input): int
    {
        if ($this->getSystemSetting('allow_self_registration', '0') !== '1') {
            throw new AuthException('Self-registration is disabled by system policy. Contact an administrator.', 403);
        }

        $username = Validator::validateUsername((string) ($input['username'] ?? ''));
        $email = Validator::validateEmail((string) ($input['email'] ?? ''));
        $fullName = Validator::sanitizeText((string) ($input['full_name'] ?? ''), 120);
        $password = (string) ($input['password'] ?? '');

        if ($fullName === '') {
            throw new ValidationException('Full name is required.');
        }

        $minLen = (int) ($this->securityConfig['auth']['password_min_length'] ?? 10);
        Validator::validatePasswordStrength($password, $minLen);

        $existing = $this->db->fetchOne('SELECT id FROM users WHERE username = ? OR email = ?', [$username, $email]);
        if ($existing !== null) {
            throw new ValidationException('Username or email is already registered.');
        }

        $this->db->beginTransaction();
        try {
            $this->db->execute(
                'INSERT INTO users (username, email, full_name, password_hash, status, password_changed_at)
                 VALUES (?, ?, ?, ?, "active", UTC_TIMESTAMP())',
                [$username, $email, $fullName, $this->hashPassword($password)]
            );
            $userId = $this->db->lastInsertId();

            // Least-privilege default: Guest role + Public clearance
            $guestRole = $this->db->fetchOne("SELECT id FROM roles WHERE slug = 'guest'");
            if ($guestRole !== null) {
                $this->db->execute('INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)', [$userId, (int) $guestRole['id']]);
            }
            $this->db->execute(
                "INSERT INTO user_attributes (user_id, department, designation, clearance_level, clearance_label, employment_status)
                 VALUES (?, 'External', 'Registered Guest', 1, 'Public', 'contractor')",
                [$userId]
            );
            $this->db->execute('INSERT INTO mfa_settings (user_id, is_enabled, is_required) VALUES (?, 0, 0)', [$userId]);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }

        $this->audit->log('user_registered', 'auth', 'register', 'INFO', $userId, $username, null, 'Self-registered with least-privilege Guest role.');
        return $userId;
    }

    public function changePassword(int $userId, string $currentPassword, string $newPassword): void
    {
        $user = $this->db->fetchOne('SELECT id, username, password_hash FROM users WHERE id = ?', [$userId]);
        if ($user === null || !password_verify($currentPassword, (string) $user['password_hash'])) {
            $this->audit->log('password_change_failed', 'auth', 'change_password', 'DENIED', $userId, $user['username'] ?? null, null, 'Incorrect current password.', null, 'medium');
            throw new AuthException('Current password is incorrect.', 401);
        }

        $minLen = (int) ($this->securityConfig['auth']['password_min_length'] ?? 10);
        Validator::validatePasswordStrength($newPassword, $minLen);

        $this->db->execute(
            'UPDATE users SET password_hash = ?, password_changed_at = UTC_TIMESTAMP() WHERE id = ?',
            [$this->hashPassword($newPassword), $userId]
        );

        // Invalidate all other sessions after credential change
        $this->session->revokeUserSessions($userId, $this->session->getSessionIdHash());
        $this->audit->log('password_changed', 'auth', 'change_password', 'GRANTED', $userId, (string) $user['username'], null, 'Password updated and other sessions revoked.');
    }

    public function requestPasswordReset(string $email): ?string
    {
        $email = Validator::validateEmail($email);
        $user = $this->db->fetchOne("SELECT id, username FROM users WHERE email = ? AND status = 'active'", [$email]);
        if ($user === null) {
            $this->audit->log('password_reset_unknown_email', 'auth', 'password_reset_request', 'INFO', null, $email, null, 'Reset requested for non-existent/inactive email.');
            return null;
        }

        $token = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        $ttl = (int) ($this->securityConfig['auth']['reset_token_ttl_seconds'] ?? 1800);
        $expiresAt = gmdate('Y-m-d H:i:s', time() + $ttl);

        $this->db->execute('UPDATE password_resets SET used_at = UTC_TIMESTAMP() WHERE user_id = ? AND used_at IS NULL', [(int) $user['id']]);
        $this->db->execute(
            'INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
            [(int) $user['id'], $tokenHash, $expiresAt]
        );

        $this->audit->log('password_reset_requested', 'auth', 'password_reset_request', 'INFO', (int) $user['id'], (string) $user['username'], null, 'Single-use password reset token issued.');
        return $token;
    }

    public function completePasswordReset(string $token, string $newPassword): void
    {
        $token = trim($token);
        if ($token === '') {
            throw new ValidationException('Reset token is required.');
        }

        $minLen = (int) ($this->securityConfig['auth']['password_min_length'] ?? 10);
        Validator::validatePasswordStrength($newPassword, $minLen);

        $tokenHash = hash('sha256', $token);
        $resetRow = $this->db->fetchOne(
            'SELECT pr.*, u.username FROM password_resets pr
             JOIN users u ON u.id = pr.user_id
             WHERE pr.token_hash = ? AND pr.used_at IS NULL AND pr.expires_at > UTC_TIMESTAMP()
             LIMIT 1',
            [$tokenHash]
        );

        if ($resetRow === null) {
            throw new AuthException('Password reset token is invalid or has expired.', 400);
        }

        $userId = (int) $resetRow['user_id'];
        $this->db->beginTransaction();
        try {
            $this->db->execute(
                "UPDATE users SET password_hash = ?, status = 'active', failed_login_attempts = 0, locked_until = NULL, password_changed_at = UTC_TIMESTAMP() WHERE id = ?",
                [$this->hashPassword($newPassword), $userId]
            );
            $this->db->execute('UPDATE password_resets SET used_at = UTC_TIMESTAMP() WHERE id = ?', [(int) $resetRow['id']]);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }

        $this->session->revokeUserSessions($userId);
        $this->audit->log('password_reset_completed', 'auth', 'password_reset', 'GRANTED', $userId, (string) $resetRow['username'], null, 'Password reset completed and active sessions revoked.');
    }

    public function logout(): void
    {
        $userId = $this->session->getUserId();
        if ($userId !== null) {
            $this->audit->log('logout', 'auth', 'logout', 'INFO', $userId, null, null, 'User signed out and session invalidated.');
        }
        $this->session->destroy();
    }

    public function isMfaMandatoryForUser(int $userId): bool
    {
        if ($this->getSystemSetting('require_mfa_for_admins', '1') !== '1') {
            return false;
        }
        $adminRole = $this->db->fetchOne(
            "SELECT 1 FROM user_roles ur
             JOIN roles r ON r.id = ur.role_id
             WHERE ur.user_id = ? AND r.slug IN ('super_admin', 'security_admin') LIMIT 1",
            [$userId]
        );
        return $adminRole !== null;
    }
}
