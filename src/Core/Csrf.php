<?php
declare(strict_types=1);

namespace SecureGate\Core;

/**
 * Layer 5: Anti-CSRF Token Management.
 */
class Csrf
{
    private const SESSION_KEY = '_securegate_csrf_token';

    public static function getToken(SessionManager $session): string
    {
        $token = $session->get(self::SESSION_KEY);
        if (!is_string($token) || strlen($token) < 32) {
            $token = bin2hex(random_bytes(32));
            $session->set(self::SESSION_KEY, $token);
        }
        return $token;
    }

    public static function field(SessionManager $session): string
    {
        $token = self::getToken($session);
        return '<input type="hidden" name="csrf_token" value="' . Validator::e($token) . '">';
    }

    public static function verify(SessionManager $session, ?string $submittedToken): void
    {
        $expected = $session->get(self::SESSION_KEY);
        if (!is_string($expected) || !is_string($submittedToken) || $submittedToken === '' || !hash_equals($expected, $submittedToken)) {
            throw new SecurityException('Invalid or expired CSRF security token. Please reload and try again.', 403);
        }
    }
}
