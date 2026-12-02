<?php

declare(strict_types=1);

namespace Componenta\Auth\Token\Tests;

use Componenta\Auth\Token\DatabaseTokenManager;
use Componenta\Auth\Token\TokenCredential;
use Componenta\Auth\Token\TokenPurpose;
use Componenta\Auth\Token\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\TestCase;

final class BindingMigrationTest extends TestCase
{
    public function testMigrationKeepsExistingTokenBindingsAndUseStatus(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = self::createLegacyDatabase();

        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $otherSubject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $magic = new TokenPurpose('magic_link');
        $reset = new TokenPurpose('password_reset');
        $existingLink = self::insertLegacyToken($database, $subject, $magic, 'existing-browser');
        $existingReset = self::insertLegacyToken($database, $subject, $reset, null);
        $usedLink = self::insertLegacyToken($database, $otherSubject, $magic, 'existing-browser', '2030-01-01 00:01:00.000000');

        self::migrate($database);
        $manager = new DatabaseTokenManager($database, new FrozenClock('2030-01-01T00:02:00Z', 'UTC'));
        $newLink = $manager->issue($subject, $magic, binding: 'new-browser');

        $migratedLink = $manager->consume($existingLink, $magic, 'existing-browser');
        self::assertNotNull($migratedLink);
        self::assertSame('existing-browser', $migratedLink->binding);
        self::assertSame('2030-01-01 00:05:00.000000', $migratedLink->expiresAt->format('Y-m-d H:i:s.u'));
        self::assertSame('new-browser', $manager->consume($newLink, $magic, 'new-browser')?->binding);
        $migratedReset = $manager->consume($existingReset, $reset);
        self::assertNotNull($migratedReset);
        self::assertNull($migratedReset->binding);
        self::assertNull($manager->consume($usedLink, $magic, 'existing-browser'));
    }

    public function testMigrationPreservesStoredMetadataAndExpandsIssuanceScopes(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = self::createLegacyDatabase();
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $otherSubject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $magic = new TokenPurpose('magic_link');
        $reset = new TokenPurpose('password_reset');
        $existingLink = self::insertLegacyToken($database, $subject, $magic, 'existing-browser');
        $existingReset = self::insertLegacyToken($database, $subject, $reset, null);
        self::insertLegacyToken($database, $otherSubject, $magic, 'earlier-browser', '2030-01-01 00:01:00.000000');
        $readMetadata = static fn (): array => $database->select(
            'subject_uuid',
            'purpose',
            'binding',
            'created_at',
            'expires_at',
            'used_at',
        )->from('auth_one_time_tokens')->orderBy('subject_uuid')->orderBy('purpose')->fetchAll();
        $before = $readMetadata();

        self::migrate($database);

        self::assertCount(3, $before);
        self::assertSame($before, $readMetadata());

        $manager = new DatabaseTokenManager($database, new FrozenClock('2030-01-01T00:02:00Z', 'UTC'));
        $newLink = $manager->issue($subject, $magic, binding: 'new-browser');

        self::assertSame('existing-browser', $manager->find($existingLink, $magic, 'existing-browser')?->binding);
        self::assertSame('new-browser', $manager->find($newLink, $magic, 'new-browser')?->binding);
        $unbound = $manager->find($existingReset, $reset);
        self::assertNotNull($unbound);
        self::assertNull($unbound->binding);
    }

    private static function createLegacyDatabase(): DatabaseInterface
    {
        return SqliteDatabaseFixture::create(<<<'SQL'
            CREATE TABLE auth_one_time_tokens (
                subject_uuid TEXT NOT NULL,
                purpose TEXT NOT NULL,
                binding TEXT NULL,
                credential_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT NULL,
                PRIMARY KEY (subject_uuid, purpose)
            );
            CREATE INDEX auth_one_time_tokens_cleanup ON auth_one_time_tokens(expires_at, used_at);
            SQL);
    }

    private static function migrate(DatabaseInterface $database): void
    {
        $migration = file_get_contents(__DIR__ . '/../resources/migrations/2026-12-01-token-binding/sqlite.sql');
        self::assertIsString($migration);
        SqliteDatabaseFixture::executeScript($database, $migration);
    }

    private static function insertLegacyToken(
        DatabaseInterface $database,
        UuidInterface $subject,
        TokenPurpose $purpose,
        ?string $binding,
        ?string $usedAt = null,
    ): TokenCredential {
        $credential = TokenCredential::generate();
        $scope = $binding === null ? '-' : 'b:' . $binding;
        $database->insert('auth_one_time_tokens')->values([
            'subject_uuid' => $subject->toString(),
            'purpose' => $purpose->value,
            'binding' => $binding,
            'credential_hash' => hash('sha256', "componenta-auth-token-v1\0{$purpose->value}\0{$scope}\0" . $credential->toString()),
            'created_at' => '2030-01-01 00:00:00.000000',
            'expires_at' => '2030-01-01 00:05:00.000000',
            'used_at' => $usedAt,
        ])->run();

        return $credential;
    }
}
