<?php
declare(strict_types=1);

/**
 * SecureGate Runtime Configuration Loader
 * Reads environment variables and optional untracked config.local.php.
 * Never store production secrets in this file.
 */

$basePath = dirname(__DIR__);
$localOverridePath = __DIR__ . '/config.local.php';
$localOverrides = file_exists($localOverridePath) ? (array) require $localOverridePath : [];

$appKey = getenv('SECUREGATE_APP_KEY') ?: '';
if ($appKey === '') {
    $keyFile = __DIR__ . '/.app.key';
    if (is_file($keyFile)) {
        $appKey = trim((string) file_get_contents($keyFile));
    } else {
        $appKey = bin2hex(random_bytes(32));
        @file_put_contents($keyFile, $appKey, LOCK_EX);
    }
}

$defaults = [
    'app' => [
        'name' => 'SecureGate',
        'subtitle' => 'Multi-Layer Access Control & Authentication System',
        'env' => getenv('SECUREGATE_ENV') ?: 'local',
        'debug' => filter_var(getenv('SECUREGATE_DEBUG') ?: 'false', FILTER_VALIDATE_BOOLEAN),
        'base_url' => getenv('SECUREGATE_BASE_URL') ?: '',
        'timezone' => 'UTC',
        'app_key' => $appKey,
        'root_path' => $basePath,
        'storage_path' => $basePath . DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR . 'resources',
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

return array_replace_recursive($defaults, $localOverrides);
