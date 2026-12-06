<?php
declare(strict_types=1);

/**
 * Master Test Runner for SecureGate (Phase 2 + Phase 4).
 * Usage: php tests/run_all.php
 */

$suites = [
    __DIR__ . '/test_auth_mfa.php',
    __DIR__ . '/test_rbac.php',
    __DIR__ . '/test_abac.php',
    __DIR__ . '/test_dac.php',
    __DIR__ . '/test_mac.php',
    __DIR__ . '/test_authz_combined.php',
];

$overallExit = 0;
foreach ($suites as $suite) {
    echo "\n>>> Running " . basename($suite) . "\n";
    $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($suite);
    passthru($cmd, $code);
    if ($code !== 0) {
        $overallExit = 1;
    }
}

echo "\n>>> Master Suite Finished (Exit Code: {$overallExit})\n";
exit($overallExit);
