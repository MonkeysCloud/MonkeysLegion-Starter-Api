<?php

declare(strict_types=1);

namespace Tests\Unit\Providers;

use App\Providers\AppProvider;
use MonkeysLegion\Core\Attribute\Provider;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(AppProvider::class)]
final class AppProviderTest extends TestCase
{
    #[Test]
    public function hasNoDefaultCustomBindings(): void
    {
        $provider = new AppProvider();

        $this->assertSame([], $provider->getDefinitions());
    }

    #[Test]
    public function hasProviderAttribute(): void
    {
        $ref = new \ReflectionClass(AppProvider::class);
        $this->assertCount(1, $ref->getAttributes(Provider::class));
    }

    #[Test]
    public function canBeInstantiated(): void
    {
        $provider = new AppProvider();

        $this->assertInstanceOf(AppProvider::class, $provider);
    }
}
