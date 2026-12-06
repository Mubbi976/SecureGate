<?php
declare(strict_types=1);

namespace SecureGate\Core;

use RuntimeException;

/**
 * Base application exception carrying safe user-facing messages.
 */
class AppException extends RuntimeException
{
    protected string $safeMessage;
    protected int $httpStatus;

    public function __construct(string $safeMessage, int $httpStatus = 400, string $internalMessage = '')
    {
        parent::__construct($internalMessage !== '' ? $internalMessage : $safeMessage);
        $this->safeMessage = $safeMessage;
        $this->httpStatus = $httpStatus;
    }

    public function getSafeMessage(): string
    {
        return $this->safeMessage;
    }

    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }
}

class AuthException extends AppException
{
    public function __construct(string $safeMessage = 'Authentication failed.', int $httpStatus = 401, string $internalMessage = '')
    {
        parent::__construct($safeMessage, $httpStatus, $internalMessage);
    }
}

class AuthorizationException extends AppException
{
    public function __construct(string $safeMessage = 'Access denied.', int $httpStatus = 403, string $internalMessage = '')
    {
        parent::__construct($safeMessage, $httpStatus, $internalMessage);
    }
}

class ValidationException extends AppException
{
    public function __construct(string $safeMessage = 'Invalid input provided.', int $httpStatus = 422, string $internalMessage = '')
    {
        parent::__construct($safeMessage, $httpStatus, $internalMessage);
    }
}

class SecurityException extends AppException
{
    public function __construct(string $safeMessage = 'Security verification failed.', int $httpStatus = 403, string $internalMessage = '')
    {
        parent::__construct($safeMessage, $httpStatus, $internalMessage);
    }
}
