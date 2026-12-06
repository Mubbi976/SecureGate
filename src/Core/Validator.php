<?php
declare(strict_types=1);

namespace SecureGate\Core;

/**
 * Layer 5: Input Validation & Output Escaping.
 */
class Validator
{
    public static function e(mixed $value): string
    {
        return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function sanitizeText(?string $value, int $maxLength = 255): string
    {
        $cleaned = trim((string) ($value ?? ''));
        $cleaned = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $cleaned) ?? '';
        if (mb_strlen($cleaned) > $maxLength) {
            $cleaned = mb_substr($cleaned, 0, $maxLength);
        }
        return $cleaned;
    }

    public static function validateUsername(string $username): string
    {
        $username = trim($username);
        if (!preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)) {
            throw new ValidationException('Username must be 3-50 characters using letters, numbers, dots, underscores, or hyphens.');
        }
        return $username;
    }

    public static function validateEmail(string $email): string
    {
        $email = strtolower(trim($email));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 120) {
            throw new ValidationException('Please provide a valid email address.');
        }
        return $email;
    }

    public static function validatePasswordStrength(string $password, int $minLength = 10): void
    {
        if (mb_strlen($password) < $minLength) {
            throw new ValidationException("Password must be at least {$minLength} characters long.");
        }
        if (!preg_match('/[A-Z]/', $password) ||
            !preg_match('/[a-z]/', $password) ||
            !preg_match('/[0-9]/', $password) ||
            !preg_match('/[^a-zA-Z0-9]/', $password)) {
            throw new ValidationException('Password must include uppercase, lowercase, a number, and a special character.');
        }
    }

    public static function validateEnum(string $value, array $allowed, string $field = 'value'): string
    {
        if (!in_array($value, $allowed, true)) {
            throw new ValidationException("Invalid {$field} selected.");
        }
        return $value;
    }

    public static function validateIntRange(mixed $value, int $min, int $max, string $field = 'value'): int
    {
        if (filter_var($value, FILTER_VALIDATE_INT) === false) {
            throw new ValidationException("Invalid integer for {$field}.");
        }
        $intVal = (int) $value;
        if ($intVal < $min || $intVal > $max) {
            throw new ValidationException("{$field} must be between {$min} and {$max}.");
        }
        return $intVal;
    }
}
