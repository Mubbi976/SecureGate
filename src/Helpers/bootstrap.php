<?php
declare(strict_types=1);

/**
 * SecureGate Application Bootstrap
 * Sets PSR-4-style autoloading, Layer 1 security headers, safe error handling, and shared services.
 */

$rootDir = dirname(__DIR__, 2);

spl_autoload_register(static function (string $class) use ($rootDir): void {
    $prefix = 'SecureGate\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $path = $rootDir . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

require_once __DIR__ . '/../Core/AppException.php';

$appConfig = require $rootDir . '/config/config.php';
$secConfig = require $rootDir . '/config/security.php';

date_default_timezone_set((string) ($appConfig['app']['timezone'] ?? 'UTC'));

if (PHP_SAPI !== 'cli') {
    \SecureGate\Core\SecurityHeaders::apply((bool) ($secConfig['session']['enforce_https'] ?? false));
}

/**
 * Lightweight Service Container for SecureGate modules.
 */
class SecureGateContainer
{
    public array $appConfig;
    public array $secConfig;
    public \SecureGate\Core\Database $db;
    public \SecureGate\Core\SessionManager $session;
    public \SecureGate\Services\AuditLogger $audit;
    public \SecureGate\Core\RateLimiter $rateLimiter;
    public \SecureGate\Services\TotpService $totp;
    public \SecureGate\Services\AuthService $auth;
    public \SecureGate\Services\RbacService $rbac;
    public \SecureGate\Services\AbacService $abac;
    public \SecureGate\Services\DacService $dac;
    public \SecureGate\Services\MacService $mac;
    public \SecureGate\Services\AuthorizationEngine $authz;
    public \SecureGate\Services\ResourceService $resources;
    public \SecureGate\Services\MonitoringService $monitoring;

    public function __construct(array $appConfig, array $secConfig, ?\PDO $pdo = null, bool $cliMode = false)
    {
        $this->appConfig = $appConfig;
        $this->secConfig = $secConfig;
        $this->db = new \SecureGate\Core\Database($appConfig['db'], $pdo);
        $this->session = new \SecureGate\Core\SessionManager($this->db, $secConfig['session'], $cliMode);
        $this->audit = new \SecureGate\Services\AuditLogger($this->db);

        $maxAttempts = $this->readIntSetting('max_failed_attempts', (int) ($secConfig['auth']['max_failed_attempts'] ?? 5));
        $lockoutSec = $this->readIntSetting('lockout_seconds', (int) ($secConfig['auth']['lockout_seconds'] ?? 300));
        $this->rateLimiter = new \SecureGate\Core\RateLimiter($this->db, $this->audit, $maxAttempts, $lockoutSec);

        $this->totp = new \SecureGate\Services\TotpService((string) $appConfig['app']['app_key'], $secConfig['mfa']);
        $this->auth = new \SecureGate\Services\AuthService($this->db, $this->session, $this->rateLimiter, $this->totp, $this->audit, $secConfig);

        // Authorization and Resource services are attached when available
        if (class_exists(\SecureGate\Services\RbacService::class)) {
            $this->rbac = new \SecureGate\Services\RbacService($this->db, $this->audit);
            $this->abac = new \SecureGate\Services\AbacService($this->db, $this->audit);
            $this->dac = new \SecureGate\Services\DacService($this->db, $this->audit);
            $this->mac = new \SecureGate\Services\MacService($this->db, $this->audit, $secConfig['classifications'] ?? []);
            $this->authz = new \SecureGate\Services\AuthorizationEngine(
                $this->db,
                $this->session,
                $this->rbac,
                $this->abac,
                $this->dac,
                $this->mac,
                $this->audit,
                $this->secConfig
            );
        }

        if (class_exists(\SecureGate\Services\ResourceService::class)) {
            $this->resources = new \SecureGate\Services\ResourceService(
                $this->db,
                $this->authz,
                $this->mac,
                $this->dac,
                $this->audit,
                $appConfig['app']['storage_path'],
                $secConfig
            );
        }

        if (class_exists(\SecureGate\Services\MonitoringService::class)) {
            $this->monitoring = new \SecureGate\Services\MonitoringService($this->db);
        }
    }

    private function readIntSetting(string $key, int $default): int
    {
        try {
            $row = $this->db->fetchOne('SELECT setting_value FROM system_settings WHERE setting_key = ?', [$key]);
            return $row !== null ? (int) $row['setting_value'] : $default;
        } catch (\Throwable) {
            return $default;
        }
    }
}
