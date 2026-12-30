<?php

declare(strict_types=1);

namespace App\Controller\Api;

use App\Providers\DeviceSessionsProvider;
use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Auth\DTO\TokenFamily;
use MonkeysLegion\Auth\Exception\AuthException;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Router\Attributes\Middleware;
use MonkeysLegion\Router\Attributes\Route;
use MonkeysLegion\Router\Attributes\RoutePrefix;
use Psr\Http\Message\ServerRequestInterface;

#[RoutePrefix('/api/v2/auth/devices')]
#[Middleware(['cors'])]
final readonly class DeviceSessionController
{
    public function __construct(
        private Config $config,
        private AuthService $auth,
        private UserProviderInterface $users,
    ) {
    }

    #[Route('GET', '/', name: 'auth.devices.index')]
    public function index(ServerRequestInterface $request): Response
    {
        $user = $this->authenticate($request);
        if ($user instanceof Response) {
            return $user;
        }

        return Response::json(['data' => array_map(
            static fn (TokenFamily $family): array => $family->toArray(),
            $this->auth->listTokenFamilies($user),
        )])->withHeader('Cache-Control', 'no-store');
    }

    #[Route('DELETE', '/{id}', name: 'auth.devices.revoke', where: ['id' => '[a-f0-9]{32}'])]
    public function revoke(ServerRequestInterface $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user instanceof Response) {
            return $user;
        }

        if (!$this->auth->revokeTokenFamily($user, $id)) {
            return self::reject('Device session not found.', 404);
        }

        return Response::noContent()->withHeader('Cache-Control', 'no-store');
    }

    private function authenticate(ServerRequestInterface $request): AuthenticatableInterface|Response
    {
        if (!$this->config->getBool(DeviceSessionsProvider::ENABLED, false)) {
            return self::reject('Device sessions are disabled.', 404);
        }

        $bearer = $request->getHeaderLine('Authorization');
        if (strlen($bearer) > 8200 || preg_match('/\ABearer ([A-Za-z0-9_.-]+)\z/i', $bearer, $match) !== 1) {
            return self::reject('Managed access token required.', 401);
        }

        try {
            $claims = $this->auth->validateAccessToken($match[1]);
        } catch (AuthException) {
            return self::reject('Managed access token required.', 401);
        }

        if (!isset($claims['device_family'])) {
            return self::reject('Managed access token required.', 401);
        }

        // Resolve the owner from the verified subject, never from the request payload or route.
        // JWT decoding inside validateAccessToken() guarantees an int|string subject.
        /** @var int|string $subject */
        $subject = $claims['sub'];
        $user = $this->users->findById($subject);
        return $user !== null && $user->getTokenVersion() === ($claims['ver'] ?? null)
            ? $user
            : self::reject('Managed access token required.', 401);
    }

    private static function reject(string $message, int $status): Response
    {
        return Response::json(['error' => $message], $status)->withHeader('Cache-Control', 'no-store');
    }
}
