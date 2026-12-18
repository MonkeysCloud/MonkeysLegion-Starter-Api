<?php

declare(strict_types=1);

namespace App\Providers;

use LogicException;
use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Contract\TokenFamilyStorageInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Contracts\AbstractServiceProvider;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Framework\Attributes\Provider;
use MonkeysLegion\Mlc\Config;
use Psr\EventDispatcher\EventDispatcherInterface;

#[Provider(context: 'http')]
final class DeviceSessionsProvider extends AbstractServiceProvider
{
    public const string ENABLED = 'device_sessions.enabled';

    public function getDefinitions(): array
    {
        return [];
    }

    public function register(Container $container, Config $config): void
    {
        if (!$config->getBool(self::ENABLED, false)) {
            return;
        }

        // Fail at HTTP boot rather than silently issuing unmanaged credentials or accepting a downgrade.
        if (
            !interface_exists(TokenFamilyStorageInterface::class)
            || !method_exists(AuthService::class, 'listTokenFamilies')
            || !method_exists(AuthService::class, 'revokeTokenFamily')
        ) {
            throw new LogicException('Managed JWT device sessions require an Auth version with token family support.');
        }

        $storage = $container->get(TokenStorageInterface::class);
        if (!$storage instanceof TokenFamilyStorageInterface) {
            throw new LogicException('Managed JWT device sessions require a token family store.');
        }

        // Keep core state configuration: the JWT guard and AuthService must use the same store.
        // When the opt-in is off the core AuthService binding remains untouched.
        $container->set(AuthService::class, static fn (Container $c): AuthService => new AuthService(
            users: $c->get(UserProviderInterface::class),
            hasher: $c->get(PasswordHasher::class),
            jwt: $c->get(JwtService::class),
            tokenStorage: $storage,
            rateLimiter: $c->get(RateLimiterInterface::class),
            twoFactor: $c->get(TotpProvider::class),
            events: $c->has(EventDispatcherInterface::class) ? $c->get(EventDispatcherInterface::class) : null,
            challengeReplayStore: $c->get(ChallengeReplayStoreInterface::class),
            totpReplayStore: $c->get(ChallengeReplayStoreInterface::class),
            manageTokenFamilies: true,
        ));
    }
}
