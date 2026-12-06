<?php
declare(strict_types=1);

/**
 * SecureGate Configuration Template
 * Copy to config.local.php or set environment variables for deployment.
 */
return [
    'app' => [
        'name' => 'SecureGate',
        'env' => getenv('SECUREGATE_ENV') ?: 'local', // 'local' or 'production'
        'debug' => false,
        'base_url' => getenv('SECUREGATE_BASE_URL') ?: '/SecureGate/public',
        'timezone' => 'UTC',
    ],
    'db' => [
        'host' => getenv('SECUREGATE_DB_HOST') ?: '127.0.0.1',
        'port' => (int) (getenv('SECUREGATE_DB_PORT') ?: 3306),
        'database' => getenv('SECUREGATE_DB_NAME') ?: 'securegate',
        'username' => getenv('SECUREGATE_DB_USER') ?: 'root',
        'password' => getenv('SECUREGATE_DB_PASS') ?: '',
        'charset' => 'utf8mb4',
    ],
];
