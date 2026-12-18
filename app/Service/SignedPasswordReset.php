<?php

declare(strict_types=1);

namespace App\Service;

use MonkeysLegion\Mlc\Config;

/** Portable password-reset credential envelope; storage still owns single use. */
final readonly class SignedPasswordReset
{
    public const TTL = 1800;
    private const DOMAIN = "monkeyslegion:password-reset\0";
    private const TOKEN = '[a-f0-9]{64}';

    private function __construct(#[\SensitiveParameter] private string $key)
    {
    }

    public static function fromConfig(Config $config): ?self
    {
        $encoded = $config->getString('app.key', '') ?? '';
        if (str_starts_with($encoded, 'base64:')) {
            $encoded = substr($encoded, 7);
        }
        $key = base64_decode($encoded, true);
        return $key !== false && strlen($key) === 32 ? new self($key) : null;
    }

    public function sign(#[\SensitiveParameter] string $token, int $expiry): string
    {
        $payload = "v1.{$expiry}.{$token}";
        return $payload . '.' . $this->mac($payload);
    }

    public function verify(#[\SensitiveParameter] string $credential, int $now): ?string
    {
        $shape = '/\A(v1\.([1-9][0-9]{0,11})\.(' . self::TOKEN . '))\.(' . self::TOKEN . ')\z/';
        if (preg_match($shape, $credential, $parts) !== 1 || (int) $parts[2] <= $now) {
            return null;
        }
        return hash_equals($this->mac($parts[1]), $parts[4]) ? $parts[3] : null;
    }

    private function mac(#[\SensitiveParameter] string $payload): string
    {
        return hash_hmac('sha256', self::DOMAIN . $payload, $this->key);
    }
}
