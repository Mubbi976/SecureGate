<?php
declare(strict_types=1);

/**
 * Lightweight Zero-Dependency PHP Assertion Test Runner.
 */
class TestRunner
{
    private int $passed = 0;
    private int $failed = 0;
    private int $skipped = 0;
    private array $failures = [];

    public function test(string $name, callable $fn): void
    {
        try {
            $result = $fn();
            if ($result === 'SKIP') {
                $this->skipped++;
                echo "  [SKIP] {$name}\n";
                return;
            }
            $this->passed++;
            echo "  [PASS] {$name}\n";
        } catch (\Throwable $e) {
            $this->failed++;
            $msg = "{$name}: {$e->getMessage()} ({$e->getFile()}:{$e->getLine()})";
            $this->failures[] = $msg;
            echo "  [FAIL] {$msg}\n";
        }
    }

    public function assertTrue(bool $condition, string $message = 'Expected true'): void
    {
        if (!$condition) {
            throw new \RuntimeException($message);
        }
    }

    public function assertFalse(bool $condition, string $message = 'Expected false'): void
    {
        if ($condition) {
            throw new \RuntimeException($message);
        }
    }

    public function assertEquals(mixed $expected, mixed $actual, string $message = ''): void
    {
        if ($expected !== $actual) {
            $prefix = $message !== '' ? "{$message} - " : '';
            throw new \RuntimeException($prefix . 'Expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
        }
    }

    public function assertThrows(string $exceptionClass, callable $fn, string $message = ''): void
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            if ($e instanceof $exceptionClass) {
                return;
            }
            throw new \RuntimeException("Expected {$exceptionClass}, caught " . get_class($e) . ': ' . $e->getMessage());
        }
        throw new \RuntimeException($message !== '' ? $message : "Expected exception {$exceptionClass} was not thrown.");
    }

    public function summary(): int
    {
        echo "\n========================================\n";
        echo "Tests Passed: {$this->passed} | Failed: {$this->failed} | Skipped: {$this->skipped}\n";
        echo "========================================\n";
        return $this->failed > 0 ? 1 : 0;
    }
}
