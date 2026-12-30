<?php

declare(strict_types=1);

namespace App\Controller\Api;

use App\Service\AccountDeletion;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Exception\AuthException;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Router\Attributes\Route;
use Psr\Http\Message\ServerRequestInterface;

final readonly class AccountDeletionController
{
    public function __construct(
        private AuthService $auth,
        private AccountDeletion $deletion,
        private RateLimiterInterface $limiter,
    ) {
    }

    #[Route('POST', '/api/v2/auth/account/delete', name: 'auth.account.delete')]
    public function submit(ServerRequestInterface $request): Response
    {
        $bearer = $request->getHeaderLine('Authorization');
        if (strlen($bearer) > 8200 || preg_match('/\ABearer ([A-Za-z0-9_.-]+)\z/i', $bearer, $match) !== 1) {
            return self::reject('Authentication required.', 401);
        }
        try {
            $claims = $this->auth->validateAccessToken($match[1]);
        } catch (AuthException) {
            return self::reject('Authentication required.', 401);
        }
        $id = filter_var($claims['sub'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $version = $claims['ver'] ?? null;
        if ($id === false || !is_int($version)) {
            return self::reject('Authentication required.', 401);
        }
        if (!$this->limiter->attempt('api-account-delete:' . $id, 5, 600)) {
            return self::reject('Too many requests.', 429);
        }
        $body = $request->getParsedBody();
        $password = is_array($body) ? ($body['password'] ?? null) : null;
        $code = is_array($body) ? ($body['code'] ?? '') : '';
        if (!is_array($body) || ($body['confirm'] ?? null) !== 'delete' || !is_string($password) || !is_string($code)
            || !$this->deletion->delete($id, $version, $password, $code)) {
            return self::reject('Account deletion was not accepted.', 422);
        }
        return Response::noContent()->withHeader('Cache-Control', 'no-store');
    }

    private static function reject(string $message, int $status): Response
    {
        return Response::json(['error' => $message], $status)->withHeader('Cache-Control', 'no-store');
    }
}
