<?php

declare(strict_types=1);

namespace Componenta\Auth\Token;

use Componenta\Stdlib\Base64UrlTokenValue;

final readonly class TokenCredential implements \JsonSerializable
{
    use Base64UrlTokenValue;

    /** @return positive-int */
    private static function rawByteCount(): int
    {
        return 32;
    }

    private static function invalidValueMessage(): string
    {
        return 'One-time token credential is invalid.';
    }

    private static function invalidLengthMessage(): string
    {
        return 'One-time token source must contain exactly 32 bytes.';
    }

    /** @return array{credential: string} */
    public function __debugInfo(): array
    {
        return ['credential' => '[REDACTED]'];
    }

    /** @return array{credential: string} */
    #[\Override]
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }
}
