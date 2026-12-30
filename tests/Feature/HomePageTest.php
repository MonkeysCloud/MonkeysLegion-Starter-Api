<?php

declare(strict_types=1);

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\Attributes\Test;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class HomePageTest extends FeatureTestCase
{
    #[Test]
    public function homePageRendersWelcome(): void
    {
        $response = $this->get('/');

        $this->assertStatus($response, 200);
        $this->assertResponseContains($response, '<title>Welcome — MonkeysLegion v2</title>');
    }

    #[Test]
    public function homePageReturnsHtml(): void
    {
        $response = $this->get('/');

        $this->assertStatus($response, 200);
        self::assertStringStartsWith('text/html', $response->getHeaderLine('Content-Type'));
    }
}
