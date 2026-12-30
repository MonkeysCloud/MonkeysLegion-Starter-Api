<?php

declare(strict_types=1);

namespace Tests\HttpFactory;

use MonkeysLegion\Http\Factory\HttpFactory;
use PHPUnit\Framework\TestCase;

final class HttpFactoryTest extends TestCase
{
    public function testCreatesAnEmptyOkResponseByDefault(): void
    {
        $response = (new HttpFactory())->createResponse();

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('OK', $response->getReasonPhrase());
        self::assertSame([], $response->getHeaders());
        self::assertSame('', (string) $response->getBody());
    }

    public function testCreatesAResponseWithTheRequestedStatus(): void
    {
        $response = (new HttpFactory())->createResponse(404);

        self::assertSame(404, $response->getStatusCode());
        self::assertSame('Not Found', $response->getReasonPhrase());
    }

    public function testUsesACustomReasonPhraseAndCreatesIndependentResponses(): void
    {
        $factory = new HttpFactory();
        $first = $factory->createResponse(503, 'Planned Maintenance');
        $second = $factory->createResponse(503);

        self::assertNotSame($first, $second);
        self::assertSame(503, $first->getStatusCode());
        self::assertSame('Planned Maintenance', $first->getReasonPhrase());
        self::assertSame('Service Unavailable', $second->getReasonPhrase());

        $first->getBody()->write('Try again later.');
        self::assertSame('', (string) $second->getBody());
    }
}
