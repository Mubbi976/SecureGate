<?php
declare(strict_types=1);

/**
 * SecureGate Database & Cryptography Seeder (CLI)
 * Usage: C:\xampp\php\php.exe database/setup.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Database setup script may only be executed from CLI.');
}

require_once __DIR__ . '/../src/Helpers/bootstrap.php';

use SecureGate\Services\AuthService;
use SecureGate\Services\TotpService;

$dbCfg = $appConfig['db'];
$dsn = sprintf('mysql:host=%s;port=%d;charset=%s', $dbCfg['host'], (int) $dbCfg['port'], $dbCfg['charset']);

echo "[SecureGate Setup] Connecting to MySQL at {$dbCfg['host']}:{$dbCfg['port']}...\n";
$pdo = new PDO($dsn, $dbCfg['username'], $dbCfg['password'], [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);

// Execute schema.sql and seed.sql statements
foreach (['schema.sql', 'seed.sql'] as $sqlFile) {
    echo "[SecureGate Setup] Applying {$sqlFile}...\n";
    $sql = file_get_contents(__DIR__ . '/' . $sqlFile);
    if ($sql === false) {
        throw new RuntimeException("Unable to read {$sqlFile}");
    }
    // Strip single-line SQL comments and split statements cleanly
    $lines = preg_split('/\R/', $sql) ?: [];
    $cleanLines = [];
    foreach ($lines as $line) {
        $trimmed = ltrim($line);
        if (str_starts_with($trimmed, '--')) {
            continue;
        }
        // Strip trailing `-- comment` that follows `;`
        $cleanLines[] = preg_replace('/;\s*--.*$/', ';', $line) ?? $line;
    }
    $statements = array_filter(array_map('trim', preg_split('/;\s*(?:\R|$)/', implode("\n", $cleanLines)) ?: []));
    foreach ($statements as $stmt) {
        if ($stmt !== '') {
            $pdo->exec($stmt);
        }
    }
}

$container = new SecureGateContainer($appConfig, $secConfig, null, true);
$db = $container->db;
$totp = $container->totp;

// Demo password (for local university demonstration ONLY)
$demoPassword = getenv('SECUREGATE_DEMO_PASS') ?: 'SecureGate#2026';
$algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
$hash = password_hash($demoPassword, $algo);

$users = $db->fetchAll('SELECT id, username, email FROM users ORDER BY id ASC');
foreach ($users as $u) {
    $db->execute(
        'UPDATE users SET password_hash = ?, password_changed_at = UTC_TIMESTAMP(), status = "active", failed_login_attempts = 0, locked_until = NULL WHERE id = ?',
        [$hash, (int) $u['id']]
    );
}

// Configure deterministic-per-setup encrypted TOTP secrets for MFA-enabled demo users
// Note: Generated dynamically or via environment/random, encrypted at rest with AES-256-GCM.
$mfaUsers = ['superadmin', 'secadmin', 'mgr_ops', 'researcher1'];
echo "\n[SecureGate Setup] Enrolling TOTP MFA & Recovery Codes for demo accounts:\n";
echo str_repeat('-', 72) . "\n";

foreach ($users as $u) {
    $uid = (int) $u['id'];
    $uname = (string) $u['username'];
    if (in_array($uname, $mfaUsers, true)) {
        $secret = $totp->generateSecret(20);
        $enc = $totp->encryptSecret($secret);
        $db->execute(
            'UPDATE mfa_settings
             SET is_enabled = 1, secret_encrypted = ?, secret_iv = ?, secret_tag = ?, enrolled_at = UTC_TIMESTAMP()
             WHERE user_id = ?',
            [$enc['ciphertext'], $enc['iv'], $enc['tag'], $uid]
        );

        $recovery = $totp->generateRecoveryCodes(8, static fn(string $c) => password_hash($c, $algo));
        $db->execute('DELETE FROM recovery_codes WHERE user_id = ?', [$uid]);
        foreach ($recovery['hashes'] as $rHash) {
            $db->execute('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)', [$uid, $rHash]);
        }

        echo sprintf(
            "User: %-12s | Secret: %-32s | Recovery[0]: %s\n",
            $uname,
            $secret,
            $recovery['plain'][0]
        );
    } else {
        echo sprintf("User: %-12s | MFA: Disabled (can be enrolled in Security Settings)\n", $uname);
    }
}

echo str_repeat('-', 72) . "\n";
echo "Demo password for all accounts: {$demoPassword}\n";
echo "[SecureGate Setup] Complete! Run `php tests/run_all.php` to verify security tests.\n";
