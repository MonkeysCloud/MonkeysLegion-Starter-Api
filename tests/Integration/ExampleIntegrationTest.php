<?php

declare(strict_types=1);

namespace Tests\Integration;

use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class ExampleIntegrationTest extends IntegrationTestCase
{
    public function testHomeRouteReturns200ThroughSequentialPipeline(): void
    {
        $home = $this->dispatch($this->get('/'));
        $this->assertStatus($home, 200);
        self::assertNotSame('', $home->getHeaderLine('X-Request-Id'));

        $missing = $this->dispatch($this->get('/__starter_test_missing_route__'));
        $this->assertStatus($missing, 404);
        self::assertNotSame('', $missing->getHeaderLine('X-Request-Id'));
        self::assertNotSame($home->getHeaderLine('X-Request-Id'), $missing->getHeaderLine('X-Request-Id'));
    }
}
