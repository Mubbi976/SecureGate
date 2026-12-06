<?php
declare(strict_types=1);

/**
 * Layer 1, 2, 5 & 6 Security Policy Defaults
 */
return [
    'session' => [
        'name' => 'SECUREGATE_SID',
        'idle_timeout' => 1800,       // 30 minutes
        'absolute_timeout' => 28800,  // 8 hours
        'cookie_httponly' => true,
        'cookie_samesite' => 'Strict',
        'enforce_https' => false,     // Enable true behind TLS in production
    ],
    'auth' => [
        'password_min_length' => 10,
        'max_failed_attempts' => 5,
        'lockout_seconds' => 300,     // 5 minutes account lockout after threshold
        'progressive_delay_base' => 1,
        'reset_token_ttl_seconds' => 1800,
        'allow_self_registration' => false,
    ],
    'mfa' => [
        'issuer' => 'SecureGate IAM',
        'totp_period' => 30,
        'totp_digits' => 6,
        'totp_window' => 1,           // +/- 1 time step tolerance
        'recovery_code_count' => 8,
        'require_for_admins' => true,
        'require_for_sensitive_resources' => true, // Confidential+ (level >= 3)
        'require_for_privilege_changes' => true,
        'require_for_policy_changes' => true,
    ],
    'classifications' => [
        1 => 'Public',
        2 => 'Internal',
        3 => 'Confidential',
        4 => 'Secret',
        5 => 'Top Secret',
    ],
    'upload' => [
        'max_bytes' => 5242880, // 5 MB
        'allowed_extensions' => ['txt', 'md', 'pdf', 'csv', 'json'],
    ],
];
