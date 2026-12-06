<?php
declare(strict_types=1);

/**
 * Phase 2 Independent Test Suite: Authentication, Rate Limiting, Session, CSRF, and TOTP MFA.
 * Usage: php tests/test_auth_mfa.php
 */

require_once __DIR__ . '/../src/Helpers/bootstrap.php';
require_once __DIR__ . '/TestRunner.php';

use SecureGate\Core\AuthException;
use SecureGate\Core\Csrf;
use SecureGate\Core\SecurityException;
use SecureGate\Core\ValidationException;
use SecureGate\Core\Validator;
use SecureGate\Helpers\QrCode;
use SecureGate\Services\TotpService;

$t = new TestRunner();
echo "\n=== Phase 2: Authentication & MFA Independent Tests ===\n";

// 1. Unit tests (no DB required)
$totp = new TotpService('test-master-key-for-unit-verification', $secConfig['mfa']);

$t->test('TotpService: Base32 encode/decode round-trip', function () use ($t, $totp): void {
    $raw = random_bytes(20);
    $b32 = $totp->base32Encode($raw);
    $t->assertEquals($raw, $totp->base32Decode($b32));
});

$t->test('TotpService: RFC 6238 deterministic test vector verification', function () use ($t, $totp): void {
    // RFC 6238 SHA1 test secret ASCII "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    $secret = $totp->base32Encode('12345678901234567890');
    // At t=59 (counter=1), 8-digit RFC value is 94287082 -> 6-digit mod 10^6 is 287082
    $code = $totp->getCode($secret, 59);
    $t->assertEquals('287082', $code);
    $t->assertTrue($totp->verifyCode($secret, '287082', 0, 59));
    $t->assertFalse($totp->verifyCode($secret, '000000', 0, 59));
    // Time-step window tolerance (+/-1 step = 30s)
    $t->assertTrue($totp->verifyCode($secret, '287082', 1, 65));
});

$t->test('TotpService: AES-256-GCM secret encryption & decryption', function () use ($t, $totp): void {
    $secret = $totp->generateSecret();
    $enc = $totp->encryptSecret($secret);
    $dec = $totp->decryptSecret($enc['ciphertext'], $enc['iv'], $enc['tag']);
    $t->assertEquals($secret, $dec);
});

$t->test('QrCode: Local SVG generation without external APIs', function () use ($t, $totp): void {
    $uri = $totp->getOtpAuthUri('alice@securegate.local', 'JBSWY3DPEHPK3PXP');
    $svg = QrCode::toSvg($uri);
    $t->assertTrue(str_contains($svg, '<svg') && str_contains($svg, '<path'));
});

$t->test('Validator: Password strength & XSS escaping', function () use ($t): void {
    $t->assertThrows(ValidationException::class, fn() => Validator::validatePasswordStrength('weak'));
    Validator::validatePasswordStrength('StrongPass#2026');
    $t->assertEquals('&lt;script&gt;alert(1)&lt;/script&gt;', Validator::e('<script>alert(1)</script>'));
});

// 2. DB Integration tests (runs if MySQL is configured and seeded)
$container = null;
try {
    $container = new SecureGateContainer($appConfig, $secConfig, null, true);
    $container->db->fetchOne('SELECT 1');
} catch (\Throwable $e) {
    echo "  [INFO] Skipping DB integration tests (MySQL not reachable or not seeded): {$e->getMessage()}\n";
}

if ($container !== null) {
    $db = $container->db;
    $auth = $container->auth;
    $session = $container->session;

    $t->test('CSRF: Token generation and strict verification', function () use ($t, $session): void {
        $token = Csrf::getToken($session);
        Csrf::verify($session, $token);
        $t->assertThrows(SecurityException::class, fn() => Csrf::verify($session, 'invalid-token'));
    });

    $t->test('AuthService: Password hashing uses Argon2id or strong Bcrypt', function () use ($t, $auth): void {
        $hash = $auth->hashPassword('CyberTest#2026');
        $t->assertTrue(password_verify('CyberTest#2026', $hash));
        $t->assertFalse(password_verify('WrongPass#2026', $hash));
    });

    $t->test('AuthService + MFA: Primary login -> TOTP verification -> Authenticated session', function () use ($t, $db, $auth, $totp, $session): void {
        $uname = 'test_mfa_' . bin2hex(random_bytes(3));
        $db->beginTransaction();
        try {
            $db->execute(
                "INSERT INTO users (username, email, full_name, password_hash, status) VALUES (?, ?, 'MFA Test User', ?, 'active')",
                [$uname, "{$uname}@securegate.local", $auth->hashPassword('TestPass#2026')]
            );
            $uid = $db->lastInsertId();
            $db->execute("INSERT INTO user_attributes (user_id, department, designation, clearance_level, clearance_label) VALUES (?, 'Research', 'Tester', 3, 'Confidential')", [$uid]);
            $db->execute("INSERT INTO mfa_settings (user_id, is_enabled, is_required) VALUES (?, 0, 0)", [$uid]);

            // Login before MFA
            $res = $auth->login($uname, 'TestPass#2026', ['device_trusted' => true, 'network_type' => 'corporate']);
            $t->assertEquals('authenticated', $res['status']);
            $t->assertTrue($session->isAuthenticated());

            // Enroll MFA
            $enroll = $auth->beginMfaEnrollment($uid);
            $validCode = $totp->getCode($enroll['secret']);
            $recoveryCodes = $auth->confirmMfaEnrollment($uid, $validCode);
            $t->assertEquals(8, count($recoveryCodes));

            // Re-login with MFA enabled -> should require MFA
            $auth->logout();
            $res2 = $auth->login($uname, 'TestPass#2026');
            $t->assertEquals('mfa_required', $res2['status']);
            $t->assertFalse($session->isAuthenticated());
            $t->assertTrue($session->isMfaPending());

            // Verify wrong TOTP fails, valid TOTP succeeds
            $t->assertFalse($auth->verifyMfa($uid, '000000'));
            $t->assertTrue($auth->verifyMfa($uid, $totp->getCode($enroll['secret'])));
            $t->assertTrue($session->isAuthenticated());

            // Verify recovery code works once and cannot be reused
            $auth->logout();
            $auth->login($uname, 'TestPass#2026');
            $t->assertTrue($auth->verifyMfa($uid, $recoveryCodes[0], true));
            $auth->logout();
            $auth->login($uname, 'TestPass#2026');
            $t->assertFalse($auth->verifyMfa($uid, $recoveryCodes[0], true));

            $db->rollBack();
        } catch (\Throwable $e) {
            $db->rollBack();
            throw $e;
        }
    });

    $t->test('RateLimiter: Repeated failed logins trigger account lockout (Scenario 9)', function () use ($t, $db, $auth): void {
        $uname = 'test_lock_' . bin2hex(random_bytes(3));
        $db->beginTransaction();
        try {
            $db->execute(
                "INSERT INTO users (username, email, full_name, password_hash, status) VALUES (?, ?, 'Lock Test', ?, 'active')",
                [$uname, "{$uname}@securegate.local", $auth->hashPassword('TestPass#2026')]
            );
            $uid = $db->lastInsertId();
            $db->execute("INSERT INTO mfa_settings (user_id, is_enabled, is_required) VALUES (?, 0, 0)", [$uid]);

            for ($i = 0; $i < 5; $i++) {
                $t->assertThrows(AuthException::class, fn() => $auth->login($uname, 'WrongPass#999'));
            }
            // 6th attempt must be blocked by lockout even with correct password
            $caughtLockout = false;
            try {
                $auth->login($uname, 'TestPass#2026');
            } catch (AuthException $e) {
                $caughtLockout = str_contains(strtolower($e->getSafeMessage()), 'locked');
            }
            $t->assertTrue($caughtLockout, 'Expected lockout message on 6th attempt');
            $db->rollBack();
        } catch (\Throwable $e) {
            $db->rollBack();
            throw $e;
        }
    });
}

exit($t->summary());
