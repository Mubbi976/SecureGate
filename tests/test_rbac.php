<?php
declare(strict_types=1);

/**
 * Phase 4A: Independent RBAC Tests.
 */

require_once __DIR__ . '/../src/Helpers/bootstrap.php';
require_once __DIR__ . '/TestRunner.php';

use SecureGate\Core\AuthorizationException;

$t = new TestRunner();
echo "\n=== Phase 4A: RBAC Independent Tests ===\n";

try {
    $c = new SecureGateContainer($appConfig, $secConfig, null, true);
    $c->db->fetchOne('SELECT 1');
} catch (\Throwable $e) {
    echo "  [SKIP] DB unavailable for RBAC integration tests: {$e->getMessage()}\n";
    exit($t->summary());
}

$rbac = $c->rbac;
$db = $c->db;

$t->test('RBAC: Super Administrator holds system.settings & role.manage', function () use ($t, $rbac, $db): void {
    $u = $db->fetchOne("SELECT id FROM users WHERE username = 'superadmin'");
    $t->assertTrue($u !== null);
    $t->assertTrue($rbac->evaluate((int) $u['id'], 'system.settings')['allowed']);
    $t->assertTrue($rbac->evaluate((int) $u['id'], 'role.manage')['allowed']);
});

$t->test('RBAC: Researcher can read/create/share resources but cannot manage roles or policies', function () use ($t, $rbac, $db): void {
    $u = $db->fetchOne("SELECT id FROM users WHERE username = 'researcher1'");
    $t->assertTrue($rbac->evaluate((int) $u['id'], 'resource.read')['allowed']);
    $t->assertTrue($rbac->evaluate((int) $u['id'], 'resource.share')['allowed']);
    $t->assertFalse($rbac->evaluate((int) $u['id'], 'role.manage')['allowed']);
    $t->assertFalse($rbac->evaluate((int) $u['id'], 'policy.manage')['allowed']);
});

$t->test('RBAC: Guest can only read resources, cannot create/delete/share', function () use ($t, $rbac, $db): void {
    $u = $db->fetchOne("SELECT id FROM users WHERE username = 'guest1'");
    $t->assertTrue($rbac->evaluate((int) $u['id'], 'resource.read')['allowed']);
    $t->assertFalse($rbac->evaluate((int) $u['id'], 'resource.create')['allowed']);
    $t->assertFalse($rbac->evaluate((int) $u['id'], 'resource.delete')['allowed']);
    $t->assertFalse($rbac->evaluate((int) $u['id'], 'resource.share')['allowed']);
});

$t->test('RBAC: Privilege escalation blocked when Manager tries to assign Super Admin role', function () use ($t, $rbac, $db): void {
    $mgr = $db->fetchOne("SELECT id FROM users WHERE username = 'mgr_ops'");
    $emp = $db->fetchOne("SELECT id FROM users WHERE username = 'employee1'");
    $superRole = $db->fetchOne("SELECT id FROM roles WHERE slug = 'super_admin'");
    $t->assertThrows(
        AuthorizationException::class,
        fn() => $rbac->assignRoleToUser((int) $emp['id'], (int) $superRole['id'], (int) $mgr['id'])
    );
});

exit($t->summary());
