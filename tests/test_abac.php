<?php
declare(strict_types=1);

/**
 * Phase 4B: Independent ABAC Policy Engine Tests.
 */

require_once __DIR__ . '/../src/Helpers/bootstrap.php';
require_once __DIR__ . '/TestRunner.php';

$t = new TestRunner();
echo "\n=== Phase 4B: ABAC Independent Tests ===\n";

try {
    $c = new SecureGateContainer($appConfig, $secConfig, null, true);
    $c->db->fetchOne('SELECT 1');
} catch (\Throwable $e) {
    echo "  [SKIP] DB unavailable for ABAC tests: {$e->getMessage()}\n";
    exit($t->summary());
}

$abac = $c->abac;

$t->test('ABAC: Research + Confidential+ clearance + trusted device + MFA allows Confidential read', function () use ($t, $abac): void {
    $res = $abac->evaluate(
        ['department' => 'Research', 'clearance_level' => 4, 'employment_status' => 'full_time'],
        ['classification_level' => 3, 'department' => 'Research', 'sensitivity_level' => 'high'],
        'read',
        ['device_trusted' => true, 'network_type' => 'corporate', 'mfa_verified' => true]
    );
    $t->assertTrue($res['allowed']);
    $t->assertFalse($res['explicit_deny']);
});

$t->test('ABAC: Untrusted device on Confidential+ triggers Explicit DENY (Scenario 6)', function () use ($t, $abac): void {
    $res = $abac->evaluate(
        ['department' => 'Research', 'clearance_level' => 4, 'employment_status' => 'full_time'],
        ['classification_level' => 3, 'department' => 'Research', 'sensitivity_level' => 'high'],
        'read',
        ['device_trusted' => false, 'network_type' => 'corporate', 'mfa_verified' => true]
    );
    $t->assertFalse($res['allowed']);
    $t->assertTrue($res['explicit_deny']);
});

$t->test('ABAC: External network on Secret+ triggers Explicit DENY', function () use ($t, $abac): void {
    $res = $abac->evaluate(
        ['department' => 'Security', 'clearance_level' => 5, 'employment_status' => 'full_time'],
        ['classification_level' => 4, 'department' => 'Security', 'sensitivity_level' => 'critical'],
        'read',
        ['device_trusted' => true, 'network_type' => 'external', 'mfa_verified' => true]
    );
    $t->assertFalse($res['allowed']);
    $t->assertTrue($res['explicit_deny']);
});

$t->test('ABAC: Terminated employment is explicitly DENIED even for Public resources', function () use ($t, $abac): void {
    $res = $abac->evaluate(
        ['department' => 'General', 'clearance_level' => 1, 'employment_status' => 'terminated'],
        ['classification_level' => 1, 'department' => 'General', 'sensitivity_level' => 'low'],
        'read',
        ['device_trusted' => true, 'network_type' => 'corporate', 'mfa_verified' => true]
    );
    $t->assertFalse($res['allowed']);
    $t->assertTrue($res['explicit_deny']);
});

$t->test('ABAC: Deny-by-Default when no ALLOW policy matches (Confidential without MFA)', function () use ($t, $abac): void {
    $res = $abac->evaluate(
        ['department' => 'Research', 'clearance_level' => 3, 'employment_status' => 'full_time'],
        ['classification_level' => 3, 'department' => 'Research', 'sensitivity_level' => 'medium'],
        'read',
        ['device_trusted' => true, 'network_type' => 'corporate', 'mfa_verified' => false]
    );
    $t->assertFalse($res['allowed']);
});

exit($t->summary());
