<?php

declare(strict_types=1);

namespace App\Controller\Api;

use App\Dto\CreateUserRequest;
use App\Repository\UserRepository;
use App\Service\UserService;
use MonkeysLegion\Auth\DTO\AuthResult;
use MonkeysLegion\Auth\Exception\AccountLockedException;
use MonkeysLegion\Auth\Exception\AuthException;
use MonkeysLegion\Auth\Exception\RateLimitExceededException;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Router\Attributes\Middleware;
use MonkeysLegion\Router\Attributes\Route;
use MonkeysLegion\Router\Attributes\RoutePrefix;
use MonkeysLegion\Router\Attributes\Throttle;
use Psr\Http\Message\ServerRequestInterface;

#[RoutePrefix('/api/v2/auth')]
#[Middleware(['cors'])]
final readonly class AuthController
{
    public function __construct(
        private UserRepository $users,
        private UserService $userService,
        private AuthService $auth,
    ) {
    }

    #[Route('POST', '/login', name: 'auth.login')]
    #[Throttle(max: 5, per: 60)]
    public function login(ServerRequestInterface $request): Response
    {
        if (!$this->available()) {
            return self::unavailable();
        }
        $email = self::bodyString($request, 'email', 254);
        $password = self::bodyString($request, 'password', 72);
        if ($email === null || $password === null || !filter_var(trim($email), FILTER_VALIDATE_EMAIL)) {
            return self::reply(['error' => 'Invalid login submission.'], 422);
        }
        $ip = $request->getAttribute('client_ip', $request->getServerParams()['REMOTE_ADDR'] ?? null);
        try {
            return self::loginResult($this->auth->login(
                strtolower(trim($email)),
                $password,
                is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null,
                userAgent: self::userAgent($request),
            ));
        } catch (AuthException $error) {
            return self::rejected($error);
        }
    }

    #[Route('POST', '/two-factor', name: 'auth.two-factor')]
    #[Throttle(max: 5, per: 60)]
    public function twoFactor(ServerRequestInterface $request): Response
    {
        if (!$this->available()) {
            return self::unavailable();
        }
        $token = self::bodyString($request, 'challenge_token', 8192);
        $code = self::bodyString($request, 'code', 128);
        if ($token === null || $code === null) {
            return self::reply(['error' => 'Invalid challenge submission.'], 422);
        }
        try {
            return self::loginResult($this->auth->verify2FA($token, $code, userAgent: self::userAgent($request)));
        } catch (AuthException $error) {
            return self::rejected($error);
        }
    }

    #[Route('POST', '/refresh', name: 'auth.refresh')]
    #[Throttle(max: 10, per: 60)]
    public function refresh(ServerRequestInterface $request): Response
    {
        if (!$this->available()) {
            return self::unavailable();
        }
        $token = self::bodyString($request, 'refresh_token', 8192);
        if ($token === null) {
            return self::reply(['error' => 'Refresh token is required.'], 422);
        }
        try {
            return self::reply(['data' => ['tokens' => $this->auth->refresh($token)->toArray()]], 200);
        } catch (AuthException $error) {
            return self::rejected($error);
        }
    }

    #[Route('POST', '/register', name: 'auth.register')]
    #[Throttle(max: 3, per: 60)]
    public function register(CreateUserRequest $dto): Response
    {
        if ($this->users->findByEmail($dto->email) !== null) {
            return self::reply(['error' => 'Validation failed', 'details' => ['email' => 'Email already registered']], 422);
        }
        $user = $this->userService->createUser($dto);
        return self::reply(['data' => ['message' => 'Registration successful', 'email' => $user->email]], 201);
    }

    #[Route('POST', '/logout', name: 'auth.logout')]
    #[Throttle(max: 10, per: 60)]
    public function logout(ServerRequestInterface $request): Response
    {
        if (!$this->available()) {
            return self::unavailable();
        }
        $header = $request->getHeaderLine('Authorization');
        if (strlen($header) > 8200 || preg_match('/\ABearer ([A-Za-z0-9_.-]+)\z/i', $header, $match) !== 1
            || $this->auth->getUserFromToken($match[1]) === null) {
            return self::reply(['error' => 'Invalid credentials'], 401);
        }
        // A version bump invalidates the refresh family too; do not advertise single-device logout.
        $this->auth->logout($match[1], allDevices: true);
        return Response::noContent()->withHeader('Cache-Control', 'no-store');
    }

    private function available(): bool
    {
        return defined(JwtService::class . '::TYPE_ACCESS');
    }

    private static function unavailable(): Response
    {
        return self::reply(['error' => 'The compatible Auth candidate is not installed.'], 503);
    }

    private static function userAgent(ServerRequestInterface $request): ?string
    {
        $value = $request->getHeaderLine('User-Agent');
        return $value !== '' && strlen($value) <= 512 && preg_match('/\A[^\p{C}]+\z/u', $value) === 1
            ? $value : null;
    }

    private static function bodyString(ServerRequestInterface $request, string $key, int $max): ?string
    {
        $body = $request->getParsedBody();
        $value = is_array($body) ? ($body[$key] ?? null) : null;
        return is_string($value) && $value !== '' && strlen($value) <= $max ? $value : null;
    }

    private static function loginResult(AuthResult $result): Response
    {
        if ($result->requires2FA) {
            return self::reply(['data' => $result->toArray()], 202);
        }
        return $result->success && $result->tokens !== null
            ? self::reply(['data' => $result->toArray()], 200)
            : self::reply(['error' => 'Invalid credentials'], 401);
    }

    private static function rejected(AuthException $error): Response
    {
        if ($error instanceof RateLimitExceededException || $error instanceof AccountLockedException) {
            return self::reply(['error' => 'Too many requests'], 429);
        }
        return self::reply(['error' => 'Invalid credentials'], 401);
    }

    /** @param array<string, mixed> $body */
    private static function reply(array $body, int $status): Response
    {
        return Response::json($body, $status)->withHeader('Cache-Control', 'no-store');
    }
}
