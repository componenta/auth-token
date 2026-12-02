<?php

declare(strict_types=1);

namespace Componenta\Auth\Token\Tests\Support;

use Cycle\Database\Config\DatabaseConfig;
use Cycle\Database\Config\SQLiteDriverConfig;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\DatabaseManager;

final class SqliteDatabaseFixture
{
    public static function create(?string $schema = null): DatabaseInterface
    {
        $database = (new DatabaseManager(new DatabaseConfig([
            'databases' => ['default' => ['connection' => 'sqlite']],
            'connections' => ['sqlite' => new SQLiteDriverConfig()],
        ])))->database('default');

        $schema ??= file_get_contents(
            dirname(__DIR__, 2) . '/resources/schema/sqlite.sql',
        );

        if (!is_string($schema)) {
            throw new \RuntimeException('Token schema is unavailable.');
        }

        self::executeScript($database, $schema);

        return $database;
    }

    public static function executeScript(DatabaseInterface $database, string $script): void
    {
        foreach (array_filter(array_map('trim', explode(';', $script))) as $sql) {
            $database->execute($sql);
        }
    }
}
