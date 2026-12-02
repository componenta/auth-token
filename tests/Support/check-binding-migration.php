<?php

declare(strict_types=1);

function applySchema(PDO $database, string $path): void
{
    $sql = file_get_contents($path);
    if ($sql === false) {
        throw new RuntimeException("Cannot read schema at {$path}.");
    }
    $database->exec($sql);
}

$engine = $argv[1] ?? '';
$port = filter_var($argv[2] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65_535]]);
if ($port === false || !in_array($engine, ['postgresql', 'mysql-8.4'], true)) {
    throw new InvalidArgumentException('Expected a database engine and its published local service port.');
}

$database = new PDO(
    $engine === 'postgresql'
        ? "pgsql:host=127.0.0.1;port={$port};dbname=auth_token_migration"
        : "mysql:host=127.0.0.1;port={$port};dbname=auth_token_migration;charset=utf8mb4",
    'migration',
    'migration',
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
);
$root = dirname(__DIR__, 2);
applySchema($database, "{$root}/.migration-baseline/resources/schema/{$engine}.sql");

$insertRow = <<<'SQL'
    INSERT INTO auth_one_time_tokens (subject_uuid, purpose, binding, credential_hash, created_at, expires_at, used_at)
    VALUES (?, ?, ?, ?, '2030-01-01 00:00:00.123456', '2030-01-01 00:05:00.234567', ?)
    SQL;
$insert = $database->prepare($insertRow);
$firstSubject = '018f6d5d-3f7a-7a9b-8c2f-123456789abc';
$secondSubject = '018f6d5d-3f7a-7a9b-8c2f-123456789abd';
// The hash columns contain inert test values that are never used as credentials.
$insert->execute([$firstSubject, 'magic_link', 'browser-one', str_repeat('1', 64), null]);
$insert->execute([$firstSubject, 'password_reset', null, str_repeat('2', 64), null]);
$insert->execute([$secondSubject, 'magic_link', 'browser-two', str_repeat('3', 64), '2030-01-01 00:01:00.345678']);

$selectRows = <<<'SQL'
    SELECT subject_uuid, purpose, binding, credential_hash, created_at, expires_at, used_at
    FROM auth_one_time_tokens
    ORDER BY credential_hash
    SQL;
$before = $database->query($selectRows)->fetchAll(PDO::FETCH_ASSOC);
applySchema($database, "{$root}/resources/migrations/2026-12-01-token-binding/{$engine}.sql");
if (count($before) !== 3 || $database->query($selectRows)->fetchAll(PDO::FETCH_ASSOC) !== $before) {
    throw new RuntimeException('The migration did not preserve all original rows and their fields.');
}

$selectIndexes = $engine === 'postgresql' ? <<<'SQL'
    SELECT CASE WHEN i.indisprimary THEN 'primary' WHEN i.indisunique THEN 'unique' ELSE 'index' END,
           string_agg(a.attname::text, ',' ORDER BY indexed.ordinal)
    FROM pg_index i
    JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS indexed(attnum, ordinal) ON TRUE
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = indexed.attnum
    WHERE i.indrelid = 'auth_one_time_tokens'::regclass AND i.indisvalid
    GROUP BY i.indexrelid, i.indisprimary, i.indisunique
    SQL
    : <<<'SQL'
    SELECT CASE WHEN INDEX_NAME = 'PRIMARY' THEN 'primary' WHEN NON_UNIQUE = 0 THEN 'unique' ELSE 'index' END,
           GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX SEPARATOR ',')
    FROM information_schema.statistics
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'auth_one_time_tokens'
    GROUP BY INDEX_NAME, NON_UNIQUE
    SQL;
$indexes = $database->query($selectIndexes)->fetchAll(PDO::FETCH_NUM);
sort($indexes);
if ($indexes !== [
    ['index', 'expires_at,used_at'],
    ['primary', 'credential_hash'],
    ['unique', 'subject_uuid,purpose,binding_key'],
]) {
    throw new RuntimeException('The migrated table has unexpected index definitions.');
}

$selectBindings = 'SELECT binding_key FROM auth_one_time_tokens ORDER BY credential_hash';
$bindings = ['b:browser-one', '', 'b:browser-two'];
if ($database->query($selectBindings)->fetchAll(PDO::FETCH_COLUMN) !== $bindings) {
    throw new RuntimeException('The migration did not derive binding keys for the existing rows.');
}

$insert = $database->prepare($insertRow);
$insert->execute([$firstSubject, 'magic_link', 'browser-three', str_repeat('4', 64), null]);
$bindings[] = 'b:browser-three';
if ($database->query($selectBindings)->fetchAll(PDO::FETCH_COLUMN) !== $bindings) {
    throw new RuntimeException('The migrated table did not preserve separate binding keys for the same subject and purpose.');
}

echo "{$engine}: three unchanged rows, primary/unique/cleanup index definitions and a second binding verified.\n";
