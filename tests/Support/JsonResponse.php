<?php

declare(strict_types=1);

namespace Tests\Support;

use PHPUnit\Framework\Assert;
use Psr\Http\Message\ResponseInterface;

final class JsonResponse
{
    /** @return array<array-key, mixed> */
    public static function decode(ResponseInterface $response): array
    {
        $body = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        Assert::assertIsArray($body, 'Expected an array or object in the JSON response.');

        return $body;
    }

    /**
     * @param array<array-key, mixed> $body
     * @return array<array-key, mixed>
     */
    public static function arrayField(array $body, string $key): array
    {
        Assert::assertArrayHasKey($key, $body);
        $value = $body[$key];
        Assert::assertIsArray($value, "Expected an array or object at JSON field '$key'.");

        return $value;
    }

    /** @param array<array-key, mixed> $body */
    public static function stringField(array $body, string|int $key): string
    {
        Assert::assertArrayHasKey($key, $body);
        $value = $body[$key];
        Assert::assertIsString($value, "Expected a string at JSON field '$key'.");

        return $value;
    }

    /** @return array<array-key, mixed> */
    public static function data(ResponseInterface $response): array
    {
        return self::arrayField(self::decode($response), 'data');
    }

    /** @return array{access_token: string, refresh_token: string} */
    public static function tokens(ResponseInterface $response): array
    {
        $tokens = self::arrayField(self::data($response), 'tokens');

        return [
            'access_token' => self::stringField($tokens, 'access_token'),
            'refresh_token' => self::stringField($tokens, 'refresh_token'),
        ];
    }
}
