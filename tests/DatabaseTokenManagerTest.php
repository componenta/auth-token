<?php

declare(strict_types=1);

namespace Componenta\Auth\Token\Tests;

use Componenta\Auth\Token\DatabaseTokenManager;
use Componenta\Auth\Token\TokenPurpose;
use Componenta\Auth\Token\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DatabaseTokenManagerTest extends TestCase
{
    public function testRejectsATableNameWithATrailingNewline(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('One-time token table name is invalid.');

        new DatabaseTokenManager($database, $clock, table: "tokens\n");
    }

    public function testCleanupBatchesUsedAndExpiredTokensAndKeepsActiveTokens(): void
    {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = new DatabaseTokenManager(SqliteDatabaseFixture::create(), $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $used = new TokenPurpose('magic_link');
        $active = new TokenPurpose('password_reset');
        $manager->issue($subject, new TokenPurpose('verify_email'), ttlSeconds: 30);
        $consumed = $manager->issue($subject, $used);
        $credential = $manager->issue($subject, $active);
        self::assertNotNull($manager->consume($consumed, $used));
        $clock->advance('+30 seconds');

        self::assertSame(1, $manager->cleanup(limit: 1));
        self::assertSame(1, $manager->cleanup(limit: 1));
        self::assertSame(0, $manager->cleanup());
        self::assertNotNull($manager->find($credential, $active));
    }

    /** @return iterable<string, array{int, string}> */
    public static function clockCorrections(): iterable
    {
        yield 'clock moved backwards' => [-1, '2030-01-01 00:00:00.500000'];
        yield 'clock advanced normally' => [1, '2030-01-01 00:00:01.500000'];
    }

    #[DataProvider('clockCorrections')]
    public function testConsumptionPreservesTheTokenTimelineAcrossClockCorrections(
        int $clockOffset,
        string $expectedUsedAt,
    ): void {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00.500000+00:00', 'UTC');
        $manager = new DatabaseTokenManager(SqliteDatabaseFixture::create(), $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $purpose = new TokenPurpose('magic_link');
        $credential = $manager->issue($subject, $purpose, binding: 'browser');
        $clock->advance(sprintf('%+d seconds', $clockOffset));
        self::assertNotNull($manager->find($credential, $purpose, 'browser'));

        $record = $manager->consume($credential, $purpose, 'browser');

        self::assertNotNull($record);
        self::assertTrue($subject->equals($record->subjectId));
        self::assertSame('browser', $record->binding);
        self::assertSame('2030-01-01 00:00:00.500000', $record->createdAt->format('Y-m-d H:i:s.u'));
        self::assertSame('2030-01-01 00:05:00.500000', $record->expiresAt->format('Y-m-d H:i:s.u'));
        self::assertSame($expectedUsedAt, $record->usedAt?->format('Y-m-d H:i:s.u'));
        self::assertNull($manager->find($credential, $purpose, 'browser'));
        self::assertNull($manager->consume($credential, $purpose, 'browser'));
        $clock->freeze('2030-01-01T00:00:02+00:00');
        self::assertNull($manager->consume($credential, $purpose, 'browser'));
    }

    public function testClockCorrectionDoesNotExtendAnUnusedTokensOriginalExpiry(): void
    {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00.500000+00:00', 'UTC');
        $manager = new DatabaseTokenManager(SqliteDatabaseFixture::create(), $clock);
        $purpose = new TokenPurpose('magic_link');
        $credential = $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            $purpose,
        );
        $clock->advance('-1 second');
        self::assertNotNull($manager->find($credential, $purpose));
        $clock->freeze('2030-01-01T00:05:00.500000+00:00');

        self::assertNull($manager->find($credential, $purpose));
        self::assertNull($manager->consume($credential, $purpose));
    }

    public function testPurposesCoexistAndReplacementInvalidatesOnlySamePurpose(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseTokenManager(
            $database,
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $magic = new TokenPurpose('magic_link');
        $reset = new TokenPurpose('password_reset');
        $firstReset = $manager->issue($subject, $reset);
        $magicToken = $manager->issue($subject, $magic, binding: 'browser');
        $secondReset = $manager->issue($subject, $reset);

        self::assertNull($manager->find($firstReset, $reset));
        self::assertNotNull($manager->find($secondReset, $reset));
        self::assertNotNull($manager->find($magicToken, $magic, 'browser'));
        self::assertNull($manager->find($secondReset, $magic));
        self::assertSame(
            2,
            $database->select()->from('auth_one_time_tokens')->count(),
        );
    }

    public function testReissuingOneBindingKeepsAnotherBindingUsable(): void
    {
        self::requireSqlite();
        $manager = new DatabaseTokenManager(
            SqliteDatabaseFixture::create(),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $purpose = new TokenPurpose('magic_link');
        $original = $manager->issue($subject, $purpose, binding: 'Browser');
        $independent = $manager->issue($subject, $purpose, binding: 'browser');

        $replacement = $manager->issue($subject, $purpose, binding: 'Browser');

        self::assertNull($manager->find($original, $purpose, 'Browser'));
        self::assertSame('Browser', $manager->consume($replacement, $purpose, 'Browser')?->binding);
        self::assertSame('browser', $manager->consume($independent, $purpose, 'browser')?->binding);
    }

    public function testReissuingBoundAndUnboundTokensKeepsIndependentScopes(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseTokenManager(
            $database,
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $purpose = new TokenPurpose('magic_link');
        $manager->issue($subject, $purpose, binding: 'Browser');
        $independent = $manager->issue($subject, $purpose, binding: 'browser');
        $manager->issue($subject, $purpose);

        $replacement = $manager->issue($subject, $purpose, binding: 'Browser');
        $unboundReplacement = $manager->issue($subject, $purpose);

        self::assertSame('Browser', $manager->find($replacement, $purpose, 'Browser')?->binding);
        self::assertSame('browser', $manager->find($independent, $purpose, 'browser')?->binding);
        $unbound = $manager->find($unboundReplacement, $purpose);
        self::assertNotNull($unbound);
        self::assertNull($unbound->binding);
        self::assertSame(3, $database->select()->from('auth_one_time_tokens')->count());
    }

    public function testBoundTokenCannotBeUsedWithAnotherBinding(): void
    {
        self::requireSqlite();
        $manager = new DatabaseTokenManager(
            SqliteDatabaseFixture::create(),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $purpose = new TokenPurpose('magic_link');
        $credential = $manager->issue(
            Uuid::fromString(
                '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
            ),
            $purpose,
            binding: 'binding-a',
        );

        self::assertNull($manager->find(
            $credential,
            $purpose,
            'binding-b',
        ));
        self::assertNull($manager->consume(
            $credential,
            $purpose,
            'binding-b',
        ));
        self::assertNotNull($manager->consume(
            $credential,
            $purpose,
            'binding-a',
        ));
    }

    public function testConsumeIsSingleUse(): void
    {
        self::requireSqlite();
        $manager = new DatabaseTokenManager(
            SqliteDatabaseFixture::create(),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $purpose = new TokenPurpose('magic_link');
        $credential = $manager->issue(
            Uuid::fromString(
                '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
            ),
            $purpose,
        );

        self::assertNotNull($manager->consume($credential, $purpose));
        self::assertNull($manager->consume($credential, $purpose));
    }

    public function testDatabaseDoesNotContainRawCredential(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseTokenManager(
            $database,
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $purpose = new TokenPurpose('password_reset');
        $credential = $manager->issue(
            Uuid::fromString(
                '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
            ),
            $purpose,
        );
        $row = $database->select()
            ->from('auth_one_time_tokens')
            ->run()
            ->fetch();

        self::assertIsArray($row);
        self::assertNotSame(
            $credential->toString(),
            $row['credential_hash'] ?? null,
        );
    }

    /** @return iterable<string, array{string}> */
    public static function invalidTimestamps(): iterable
    {
        yield 'nonexistent calendar date' => ['2030-02-30 00:00:00'];
        yield 'overflowing hour with microseconds' => ['2030-01-01 24:00:00.000000'];
    }

    #[DataProvider('invalidTimestamps')]
    public function testInvalidStoredExpiryCannotAuthorizeToken(string $expiresAt): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseTokenManager($database, new FrozenClock('2030-01-01T00:00:00Z', 'UTC'));
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $purpose = new TokenPurpose('password_reset');
        $credential = $manager->issue($subject, $purpose);
        $database->update('auth_one_time_tokens')->where('subject_uuid', $subject->toString())
            ->values(['expires_at' => $expiresAt])->run();

        foreach (['find', 'consume'] as $operation) {
            try {
                $manager->{$operation}($credential, $purpose);
                self::fail('Invalid stored expiry was accepted.');
            } catch (\UnexpectedValueException $exception) {
                self::assertSame('Persisted one-time token timestamp is invalid.', $exception->getMessage());
            }
            self::assertSame(1, $database->select()->from('auth_one_time_tokens')->where('used_at', null)->count());
        }

        $database->update('auth_one_time_tokens')->where('subject_uuid', $subject->toString())
            ->values(['expires_at' => '2030-01-01 00:05:00.1'])->run();
        $record = $manager->consume($credential, $purpose);
        self::assertNotNull($record);
        self::assertSame('2030-01-01 00:05:00.100000', $record->expiresAt->format('Y-m-d H:i:s.u'));
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
