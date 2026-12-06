<?php
declare(strict_types=1);

namespace SecureGate\Core;

use PDO;
use PDOException;

/**
 * Parameterized PDO Database Abstraction (Layer 5: Data Security).
 */
class Database
{
    private PDO $pdo;
    private int $txDepth = 0;

    public function __construct(array $config, ?PDO $existingPdo = null)
    {
        if ($existingPdo !== null) {
            $this->pdo = $existingPdo;
            return;
        }

        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $config['host'] ?? '127.0.0.1',
            (int) ($config['port'] ?? 3306),
            $config['database'] ?? 'securegate',
            $config['charset'] ?? 'utf8mb4'
        );

        try {
            $this->pdo = new PDO(
                $dsn,
                (string) ($config['username'] ?? 'root'),
                (string) ($config['password'] ?? ''),
                [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES   => false,
                ]
            );
        } catch (PDOException $e) {
            throw new AppException(
                'Database connection unavailable. Verify MySQL is running and configured.',
                500,
                'DB connection error: ' . $e->getMessage()
            );
        }
    }

    public function getPdo(): PDO
    {
        return $this->pdo;
    }

    public function fetchOne(string $sql, array $params = []): ?array
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    public function fetchAll(string $sql, array $params = []): array
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->fetchAll();
    }

    public function execute(string $sql, array $params = []): int
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->rowCount();
    }

    public function lastInsertId(): int
    {
        return (int) $this->pdo->lastInsertId();
    }

    public function beginTransaction(): void
    {
        if ($this->txDepth === 0) {
            $this->pdo->beginTransaction();
        } else {
            $this->pdo->exec('SAVEPOINT sg_sp_' . $this->txDepth);
        }
        $this->txDepth++;
    }

    public function commit(): void
    {
        if ($this->txDepth <= 0) {
            return;
        }
        $this->txDepth--;
        if ($this->txDepth === 0) {
            $this->pdo->commit();
        } else {
            $this->pdo->exec('RELEASE SAVEPOINT sg_sp_' . $this->txDepth);
        }
    }

    public function rollBack(): void
    {
        if ($this->txDepth <= 0) {
            return;
        }
        $this->txDepth--;
        if ($this->txDepth === 0) {
            $this->pdo->rollBack();
        } else {
            $this->pdo->exec('ROLLBACK TO SAVEPOINT sg_sp_' . $this->txDepth);
        }
    }
}
