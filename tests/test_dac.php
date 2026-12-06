<?php
declare(strict_types=1);

/**
 * Phase 4C: Independent DAC Ownership & Sharing Tests.
 */

require_once __DIR__ . '/../src/Helpers/bootstrap.php';
require_once __DIR__ . '/TestRunner.php';

use SecureGate\Core\AuthorizationException;

$t = new TestRunner();
echo "\n=== Phase 4C: DAC Independent Tests ===\n";

try {
    $c = new SecureGateContainer($appConfig, $secConfig, null, true);
    $c->db->fetchOne('SELECT 1');
} catch (\Throwable $e) {
    echo "  [SKIP] DB unavailable for DAC tests: {$e->getMessage()}\n";
    exit($t->summary());
}

$dac = $c->dac;
$db = $c->db;

$t->test('DAC: Owner has full discretionary access to owned resource', function () use ($t, $dac, $db): void {
    $r3 = $db->fetchOne('SELECT * FROM resources WHERE id = 3');
    $researcher1 = $db->fetchOne("SELECT id FROM users WHERE username = 'researcher1'");
    $res = $dac->evaluate((int) $researcher1['id'], $r3, 'read');
    $t->assertTrue($res['allowed']);
    $t->assertEquals('owner', $res['via']);
});

$t->test('DAC: Unshared user is denied by DAC', function () use ($t, $dac, $db): void {
    $r3 = $db->fetchOne('SELECT * FROM resources WHERE id = 3');
    $guest = $db->fetchOne("SELECT id FROM users WHERE username = 'guest1'");
    $res = $dac->evaluate((int) $guest['id'], $r3, 'read');
    $t->assertFalse($res['allowed']);
});

$t->test('DAC: Owner can grant and revoke read/download permissions (Scenario 5)', function () use ($t, $dac, $db): void {
    $r3 = $db->fetchOne('SELECT * FROM resources WHERE id = 3');
    $owner = $db->fetchOne("SELECT id FROM users WHERE username = 'researcher1'");
    $emp = $db->fetchOne("SELECT id FROM users WHERE username = 'employee1'");

    $db->beginTransaction();
    try {
        $dac->grantPermission((int) $r3['id'], (int) $emp['id'], ['can_read' => 1, 'can_download' => 1], (int) $owner['id']);
        $t->assertTrue($dac->evaluate((int) $emp['id'], $r3, 'read')['allowed']);
        $t->assertFalse($dac->evaluate((int) $emp['id'], $r3, 'update')['allowed']);

        $dac->revokePermission((int) $r3['id'], (int) $emp['id'], (int) $owner['id']);
        $t->assertFalse($dac->evaluate((int) $emp['id'], $r3, 'read')['allowed']);
        $db->rollBack();
    } catch (\Throwable $e) {
        $db->rollBack();
        throw $e;
    }
});

$t->test('DAC: Non-owner cannot grant shares on someone else\'s resource', function () use ($t, $dac, $db): void {
    $r3 = $db->fetchOne('SELECT * FROM resources WHERE id = 3');
    $emp = $db->fetchOne("SELECT id FROM users WHERE username = 'employee1'");
    $guest = $db->fetchOne("SELECT id FROM users WHERE username = 'guest1'");
    $t->assertThrows(
        AuthorizationException::class,
        fn() => $dac->grantPermission((int) $r3['id'], (int) $guest['id'], ['can_read' => 1], (int) $emp['id'])
    );
});

exit($t->summary());
