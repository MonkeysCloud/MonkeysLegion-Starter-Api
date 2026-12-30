<?php

declare(strict_types=1);

use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Database\Types\DatabaseDriver;

$container = require dirname(__DIR__) . '/bootstrap.php';
$connection = $container->get(ConnectionInterface::class);
if (!$connection instanceof ConnectionInterface) {
    throw new RuntimeException('The configured database service is not a connection.');
}

$sql = match ($connection->getDriver()) {
    DatabaseDriver::MySQL, DatabaseDriver::PostgreSQL => 'SELECT VERSION()',
    DatabaseDriver::SQLite => 'SELECT sqlite_version()',
};

print_r($connection->query($sql)->fetchAll(PDO::FETCH_ASSOC));
