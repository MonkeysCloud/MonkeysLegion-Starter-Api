<?php

declare(strict_types=1);

namespace Tests\Support;

use PDO;
use PDOStatement;
use PHPUnit\Framework\Assert;

final class TestDatabase
{
    public static function query(PDO $db, string $sql): PDOStatement
    {
        $statement = $db->query($sql);
        Assert::assertInstanceOf(PDOStatement::class, $statement, 'Fixture query failed: ' . $sql);

        return $statement;
    }

    public static function stringColumn(PDO $db, string $sql): string
    {
        $value = self::query($db, $sql)->fetchColumn();
        Assert::assertIsString($value, 'Expected a string column: ' . $sql);

        return $value;
    }

}
