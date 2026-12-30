<?php

declare(strict_types=1);

namespace App\Providers;

use App\Support\TypedService;
use LogicException;
use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Contract\TokenFamilyStorageInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\TwoFactor\TotpProvider;
use MonkeysLegion\Contracts\AbstractServiceProvider;
use MonkeysLegion\Core\Attribute\Provider;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Mlc\Config;
use Psr\EventDispatcher\EventDispatcherInterface;
use ReflectionClass;

// Preserve the all-context discovery previously supplied by AbstractServiceProvider.
#[Provider]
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
        $authService = new ReflectionClass(AuthService::class);
        if (
            !interface_exists(TokenFamilyStorageInterface::class)
            || !$authService->hasMethod('listTokenFamilies')
            || !$authService->hasMethod('revokeTokenFamily')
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
            users: TypedService::get($c, UserProviderInterface::class),
            hasher: TypedService::get($c, PasswordHasher::class),
            jwt: TypedService::get($c, JwtService::class),
            tokenStorage: $storage,
            rateLimiter: TypedService::get($c, RateLimiterInterface::class, nullable: true),
            twoFactor: TypedService::get($c, TotpProvider::class, nullable: true),
            events: $c->has(EventDispatcherInterface::class)
                ? TypedService::get($c, EventDispatcherInterface::class, nullable: true)
                : null,
            challengeReplayStore: TypedService::get($c, ChallengeReplayStoreInterface::class, nullable: true),
            // The core Auth provider binds both replay contracts to this store.
            totpReplayStore: TypedService::get(
                $c,
                TotpReplayStoreInterface::class,
                nullable: true,
                id: ChallengeReplayStoreInterface::class,
            ),
            manageTokenFamilies: true,
        ));
    }
}
