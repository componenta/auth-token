<?php

declare(strict_types=1);

namespace Componenta\Auth\Token\Tests;

use Componenta\Auth\Token\DatabaseTokenManager;
use Componenta\Auth\Token\TokenPurpose;
use Componenta\Auth\Token\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class LookupExpiryTest extends TestCase
{
    /** @return iterable<string, array{int, bool}> */
    public static function readDelays(): iterable
    {
        yield 'read completes before expiry' => [29, true];
        yield 'read completes at expiry' => [30, false];
        yield 'read completes after expiry' => [31, false];
    }

    #[DataProvider('readDelays')]
    public function testIssueDoesNotReturnExpiredCredential(int $delay, bool $accepted): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $tokens = new DatabaseTokenManager($database, $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $purpose = new TokenPurpose('password_reset');
        $otherPurpose = new TokenPurpose('magic_link');
        $previous = $tokens->issue($subject, $purpose);
        $other = $tokens->issue($subject, $otherPurpose);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $delay) extends AbstractLogger {
            public bool $advanced = false;
            public function __construct(private FrozenClock $clock, private int $delay) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (!$this->advanced && str_starts_with((string) $message, 'INSERT')) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);
        $credential = null;
        $failure = null;
        try {
            $credential = $tokens->issue($subject, $purpose, ttlSeconds: 30);
        } catch (\RuntimeException $exception) {
            $failure = $exception;
        }

        self::assertTrue($logger->advanced);
        self::assertSame($accepted, $credential !== null);
        if ($accepted) {
            self::assertNull($failure);
            self::assertNotNull($credential);
            self::assertNotNull($tokens->find($credential, $purpose));
        } else {
            self::assertInstanceOf(\RuntimeException::class, $failure);
            self::assertSame('One-time token expired before issuance completed.', $failure->getMessage());
        }

        self::assertNull($tokens->find($previous, $purpose));
        self::assertNotNull($tokens->find($other, $otherPurpose));
        self::assertSame($accepted ? 1 : 0, $database->select()->from('auth_one_time_tokens')
            ->where('purpose', $purpose->value)->count());
    }

    /** @return iterable<string, array{bool, bool}> */
    public static function compensationCases(): iterable
    {
        yield 'expired without replacement' => [false, false];
        yield 'clock failure without replacement' => [true, false];
        yield 'expired with concurrent replacement' => [false, true];
        yield 'clock failure with concurrent replacement' => [true, true];
    }

    #[DataProvider('compensationCases')]
    public function testIssuanceCompensationDoesNotDeleteAConcurrentReplacement(
        bool $clockFails,
        bool $replace,
    ): void {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $purpose = new TokenPurpose('password_reset');
        $otherPurpose = new TokenPurpose('magic_link');
        $writer = new DatabaseTokenManager($database, $clock);
        $previous = $writer->issue($subject, $purpose);
        $unrelated = $writer->issue($subject, $otherPurpose);
        $replacement = null;
        $clockError = new \RuntimeException('Synthetic completion clock failure.');
        $reads = 0;
        $completionClock = $this->createStub(ClockInterface::class);
        $completionClock->method('now')->willReturnCallback(
            static function () use ($clock, $writer, $subject, $purpose, $clockFails, $replace, $clockError, &$replacement, &$reads): \DateTimeImmutable {
                if (++$reads === 1) {
                    return $clock->now();
                }

                $clock->advance('+30 seconds');
                if ($replace) {
                    // Deterministic interleaving on the same connection: the
                    // replacement commits before the original issue compensates.
                    $replacement = $writer->issue($subject, $purpose);
                }
                if ($clockFails) {
                    throw $clockError;
                }
                return $clock->now();
            },
        );

        $failure = null;
        try {
            (new DatabaseTokenManager($database, $completionClock))->issue($subject, $purpose, ttlSeconds: 30);
            self::fail('A late issue must not return a credential.');
        } catch (\RuntimeException $exception) {
            $failure = $exception;
        }

        self::assertSame(2, $reads, 'Compensation must not consult the failed completion clock.');
        self::assertInstanceOf(\RuntimeException::class, $failure);
        if ($clockFails) {
            self::assertSame($clockError, $failure);
        } else {
            self::assertSame('One-time token expired before issuance completed.', $failure->getMessage());
        }
        self::assertNull($writer->find($previous, $purpose));
        self::assertNotNull($writer->find($unrelated, $otherPurpose));
        if ($replace) {
            self::assertNotNull($replacement);
            self::assertNotNull($writer->consume($replacement, $purpose));
        } else {
            self::assertSame(0, $database->select()->from('auth_one_time_tokens')
                ->where('purpose', $purpose->value)->count());
        }
    }

    #[DataProvider('readDelays')]
    public function testLookupDoesNotReturnATokenExpiredDuringItsRead(
        int $delay,
        bool $accepted,
    ): void {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $tokens = new DatabaseTokenManager($database, $clock);
        $purpose = new TokenPurpose('password_reset');
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $credential = $tokens->issue($subject, $purpose, ttlSeconds: 30);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $delayOnRead = new class($clock, $delay) extends AbstractLogger {
            public bool $advanced = false;

            public function __construct(private FrozenClock $clock, private int $delay) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (!$this->advanced && str_starts_with((string) $message, 'SELECT')) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($delayOnRead);

        $record = $tokens->find($credential, $purpose);

        self::assertTrue($delayOnRead->advanced, 'The lookup must cross the delayed read boundary.');
        self::assertSame($accepted, $record !== null);

        if ($accepted) {
            self::assertNotNull($record);
            self::assertTrue($subject->equals($record->subjectId));
            self::assertNull($record->usedAt);
            self::assertNotNull($tokens->find($credential, $purpose));
            self::assertNotNull($tokens->consume($credential, $purpose));
            self::assertNull($tokens->find($credential, $purpose));
        } else {
            self::assertNull($tokens->consume($credential, $purpose));
        }
    }
}
