<?php
declare(strict_types=1);

/**
 * Phase 4D: Independent MAC Clearance & Classification Hierarchy Tests.
 */

require_once __DIR__ . '/../src/Helpers/bootstrap.php';
require_once __DIR__ . '/TestRunner.php';

use SecureGate\Core\AuthorizationException;
use SecureGate\Core\Database;
use SecureGate\Services\AuditLogger;
use SecureGate\Services\MacService;

$t = new TestRunner();
echo "\n=== Phase 4D: MAC Independent Tests ===\n";

// Pure logic tests (even without DB)
$dummyDb = new class extends Database {
    public function __construct() {}
};
$dummyAudit = new class($dummyDb) extends AuditLogger {
    public function __construct(Database $db) {}
    public function log(string $eventType, string $category, string $action, string $decision = 'INFO', ?int $userId = null, ?string $username = null, ?int $resourceId = null, ?string $reason = null, ?string $policySummary = null, string $severity = 'low'): void {}
};
$mac = new MacService($dummyDb, $dummyAudit, $secConfig['classifications']);

$t->test('MAC: No Read Up - Confidential (L3) cannot read Secret (L4)', function () use ($t, $mac): void {
    $res = $mac->evaluate(3, 4, 'read');
    $t->assertFalse($res['allowed']);
    $t->assertEquals('no_read_up', $res['rule']);
});

$t->test('MAC: Secret (L4) can read Confidential (L3) and Secret (L4)', function () use ($t, $mac): void {
    $t->assertTrue($mac->evaluate(4, 3, 'read')['allowed']);
    $t->assertTrue($mac->evaluate(4, 4, 'read')['allowed']);
});

$t->test('MAC: No Write Down - Secret (L4) cannot write to Internal (L2) without explicit policy', function () use ($t, $mac): void {
    $res = $mac->evaluate(4, 2, 'update', false);
    $t->assertFalse($res['allowed']);
    $t->assertEquals('no_write_down', $res['rule']);
});

$t->test('MAC: Explicit Write-Down Policy permits authorized declassification write', function () use ($t, $mac): void {
    $res = $mac->evaluate(4, 2, 'update', true);
    $t->assertTrue($res['allowed']);
    $t->assertEquals('explicit_write_down_policy', $res['rule']);
});

try {
    $c = new SecureGateContainer($appConfig, $secConfig, null, true);
    $c->db->fetchOne('SELECT 1');
    $t->test('MAC: Resource owner without classification.manage cannot change mandatory classification', function () use ($t, $c): void {
        $researcher1 = $c->db->fetchOne("SELECT id FROM users WHERE username = 'researcher1'");
        $t->assertThrows(
            AuthorizationException::class,
            fn() => $c->mac->setResourceClassification(3, 1, (int) $researcher1['id'], false)
        );
    });
} catch (\Throwable $e) {
    echo "  [INFO] Skipping DB MAC tamper test (DB unavailable): {$e->getMessage()}\n";
}

exit($t->summary());
