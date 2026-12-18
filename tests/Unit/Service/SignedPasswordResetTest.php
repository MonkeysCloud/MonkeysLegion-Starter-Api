<?php

declare(strict_types=1);

namespace Tests\Unit\Service;

use App\Service\SignedPasswordReset;
use MonkeysLegion\Mlc\Config;
use PHPUnit\Framework\TestCase;

final class SignedPasswordResetTest extends TestCase
{
    public function testInteroperabilityVectorAndExactExpiryBoundary(): void
    {
        $key = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
        $signer = SignedPasswordReset::fromConfig(new Config(['app' => ['key' => 'base64:' . $key]]));
        self::assertNotNull($signer);
        $token = str_repeat('ab', 32);
        $expiry = 2000000000;
        $signed = 'v1.2000000000.' . $token . '.d07485f799854d8ca62dc17b22b26720120d0db11a0c043a9a8226cfc2d28db4';
        self::assertSame($signed, $signer->sign($token, $expiry));
        self::assertSame($token, $signer->verify($signed, $expiry - 1));
        self::assertNull($signer->verify($signed, $expiry));
        self::assertNull($signer->verify(str_replace('.2000000000.', '.2000000001.', $signed), $expiry - 1));
        self::assertNull($signer->verify('v2' . substr($signed, 2), $expiry - 1));
        self::assertNull($signer->verify($signed . "\n", $expiry - 1));
        self::assertNull($signer->verify($token, $expiry - 1));

        $other = SignedPasswordReset::fromConfig(new Config(['app' => ['key' => base64_encode(str_repeat('k', 32))]]));
        self::assertNotNull($other);
        self::assertNull($other->verify($signed, $expiry - 1));
        self::assertNull(SignedPasswordReset::fromConfig(new Config(['app' => ['key' => 'base64:invalid']])));
        self::assertNull(SignedPasswordReset::fromConfig(new Config([])));
    }
}
