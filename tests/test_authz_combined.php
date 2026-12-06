<?php
declare(strict_types=1);

/**
 * Phase 4E: Combined AuthorizationEngine Tests (All 8 Checks + Scenarios 1-10).
 */

require_once __DIR__ . '/../src/Helpers/bootstrap.php';
require_once __DIR__ . '/TestRunner.php';

$t = new TestRunner();
echo "\n=== Phase 4E: Combined Authorization Engine Tests (Scenarios 1-10) ===\n";

try {
    $c = new SecureGateContainer($appConfig, $secConfig, null, true);
    $c->db->fetchOne('SELECT 1');
} catch (\Throwable $e) {
    echo "  [SKIP] DB unavailable for combined AuthorizationEngine tests: {$e->getMessage()}\n";
    exit($t->summary());
}

$db = $c->db;
$authz = $c->authz;

$getUser = static fn(string $u): array => $db->fetchOne('SELECT * FROM users WHERE username = ?', [$u]);
$getRes  = static fn(int $id): array => $db->fetchOne('SELECT * FROM resources WHERE id = ?', [$id]);

$t->test('Scenario 2: Researcher1 accesses permitted Confidential Resource 3 with MFA & trusted device -> GRANTED', function () use ($t, $authz, $getUser, $getRes): void {
    $u = $getUser('researcher1');
    $r = $getRes(3);
    $res = $authz->evaluate((int) $u['id'], 'read', $r, [
        'authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate',
    ]);
    $t->assertEquals('GRANTED', $res['decision']);
    $t->assertEquals(8, count($res['policy_summary']));
});

$t->test('Scenario 3: Guest1 attempts resource creation without required role -> RBAC DENIED', function () use ($t, $authz, $getUser): void {
    $u = $getUser('guest1');
    $res = $authz->evaluate((int) $u['id'], 'create', ['classification_level' => 1, 'department' => 'External'], [
        'authenticated' => true, 'mfa_verified' => false, 'device_trusted' => true, 'network_type' => 'corporate',
    ]);
    $t->assertEquals('DENIED', $res['decision']);
    $t->assertEquals('FAIL', $res['policy_summary'][2]['status']); // Step 3 RBAC
});

$t->test('Scenario 4: Employee1 (Internal L2) attempts Secret Resource 4 (even with DAC grant) -> MAC DENIED', function () use ($t, $db, $authz, $getUser, $getRes): void {
    $emp = $getUser('employee1');
    $sec = $getUser('secadmin');
    $r4 = $getRes(4);

    $db->beginTransaction();
    try {
        // Even if owner grants DAC read, MAC + ABAC must STILL deny!
        $c_dac = new \SecureGate\Services\DacService($db, new \SecureGate\Services\AuditLogger($db));
        $c_dac->grantPermission(4, (int) $emp['id'], ['can_read' => 1], (int) $sec['id'], true);

        $res = $authz->evaluate((int) $emp['id'], 'read', $r4, [
            'authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate',
        ]);
        $t->assertEquals('DENIED', $res['decision']);
        $t->assertEquals('FAIL', $res['policy_summary'][5]['status']); // Step 6 MAC
        $db->rollBack();
    } catch (\Throwable $e) {
        $db->rollBack();
        throw $e;
    }
});

$t->test('Scenario 5: Manager (mgr_ops, L3) reads Confidential Resource 3 shared via DAC -> GRANTED', function () use ($t, $authz, $getUser, $getRes): void {
    $mgr = $getUser('mgr_ops');
    $r3 = $getRes(3);
    $res = $authz->evaluate((int) $mgr['id'], 'read', $r3, [
        'authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate',
    ]);
    $t->assertEquals('GRANTED', $res['decision']);
    $t->assertEquals('PASS', $res['policy_summary'][4]['status']); // Step 5 DAC
});

$t->test('Scenario 6: Researcher1 on untrusted device attempts Confidential Resource 3 -> ABAC Explicit DENY', function () use ($t, $authz, $getUser, $getRes): void {
    $u = $getUser('researcher1');
    $r = $getRes(3);
    $res = $authz->evaluate((int) $u['id'], 'read', $r, [
        'authenticated' => true, 'mfa_verified' => true, 'device_trusted' => false, 'network_type' => 'corporate',
    ]);
    $t->assertEquals('DENIED', $res['decision']);
    $t->assertEquals('FAIL', $res['policy_summary'][6]['status']); // Step 7 Explicit Deny
});

$t->test('Scenario 7: SuperAdmin attempts policy.manage without MFA verified -> MFA DENIED', function () use ($t, $authz, $getUser): void {
    $u = $getUser('superadmin');
    $res = $authz->evaluate((int) $u['id'], 'policy.manage', null, [
        'authenticated' => true, 'mfa_verified' => false, 'device_trusted' => true, 'network_type' => 'corporate',
    ]);
    $t->assertEquals('DENIED', $res['decision']);
    $t->assertEquals('FAIL', $res['policy_summary'][1]['status']); // Step 2 MFA
});

$t->test('Scenario 8: Unauthenticated direct request to Top Secret Resource 5 -> DENIED', function () use ($t, $authz, $getRes): void {
    $r5 = $getRes(5);
    $res = $authz->evaluate(null, 'read', $r5, [
        'authenticated' => false, 'mfa_verified' => false, 'device_trusted' => true, 'network_type' => 'external',
    ]);
    $t->assertEquals('DENIED', $res['decision']);
    $t->assertEquals('FAIL', $res['policy_summary'][0]['status']); // Step 1 Auth
});

$t->test('Scenario 10: Authorization decisions are persisted to audit_logs', function () use ($t, $db, $authz, $getUser, $getRes): void {
    $before = (int) ($db->fetchOne('SELECT COUNT(*) AS c FROM audit_logs')['c'] ?? 0);
    $u = $getUser('researcher1');
    $r = $getRes(3);
    $authz->evaluate((int) $u['id'], 'read', $r, [
        'authenticated' => true, 'mfa_verified' => true, 'device_trusted' => true, 'network_type' => 'corporate',
    ], true);
    $after = (int) ($db->fetchOne('SELECT COUNT(*) AS c FROM audit_logs')['c'] ?? 0);
    $t->assertTrue($after > $before, 'Expected audit_logs row count to increase');
});

exit($t->summary());
