<?php

declare(strict_types=1);

namespace App\Service;

use PDO;

/**
 * Serialize account-owned inserts and deletion on the users row.
 *
 * @phpstan-type AccountRow array{id: int|string, email: string, token_version: int|string, email_verified_at: ?string, password_hash: string, two_factor_secret: ?string}
 */
final class AccountTransaction
{
    /**
     * @template T
     * @param callable(PDO): T $work
     * @return T
     */
    public static function run(PDO $db, callable $work): mixed
    {
        if ($db->inTransaction() || $db->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('Account writes require their own exception-mode transaction.');
        }
        $db->beginTransaction();
        try {
            $result = $work($db);
            if (!$db->commit()) {
                throw new \RuntimeException('Could not commit the account change.');
            }
            return $result;
        } catch (\Throwable $error) {
            self::rollBackIfOpen($db);
            throw $error;
        }
    }

    public static function rollBackIfOpen(PDO $db): void
    {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
    }

    /** @return AccountRow|null */
    public static function lockUser(PDO $db, int $id): ?array
    {
        // SQLite serializes writers; if a concurrent write invalidates this read
        // snapshot, the attempted write fails instead of inserting stale data.
        $lock = match ($db->getAttribute(PDO::ATTR_DRIVER_NAME)) {
            'sqlite' => '',
            'mysql', 'pgsql' => ' FOR UPDATE',
            default => throw new \LogicException('Unsupported account database driver.'),
        };
        $stmt = $db->prepare('SELECT id, email, token_version, email_verified_at, password_hash, two_factor_secret'
            . ' FROM users WHERE id = ?' . $lock);
        $stmt->execute([$id]);
        /** @var AccountRow|false $row Columns selected from the users table. */
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        $stmt->closeCursor();
        return $row === false ? null : $row;
    }
}
