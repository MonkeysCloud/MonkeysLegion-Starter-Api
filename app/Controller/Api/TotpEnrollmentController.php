<?php

declare(strict_types=1);

namespace App\Controller\Api;

use App\Service\TotpEnrollment;
use MonkeysLegion\Auth\Contract\ChallengeReplayStoreInterface;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Contract\TotpReplayStoreInterface;
use MonkeysLegion\Auth\Exception\AuthException;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Router\Attributes\Route;
use MonkeysLegion\Router\Attributes\RoutePrefix;
use Psr\Http\Message\ServerRequestInterface;

#[RoutePrefix('/api/v2/auth/two-factor/enrollment')]
final readonly class TotpEnrollmentController
{
    public function __construct(
        private AuthService $auth,
        private TotpEnrollment $enrollment,
        private RateLimiterInterface $limiter,
        private ChallengeReplayStoreInterface $replay,
    ) {
    }

    #[Route('POST', '/begin', name: 'auth.totp.begin')]
    public function begin(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'begin');
    }

    #[Route('POST', '/confirm', name: 'auth.totp.confirm')]
    public function confirm(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'confirm');
    }

    #[Route('POST', '/recovery-codes', name: 'auth.totp.recovery')]
    public function regenerateRecoveryCodes(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'regenerate');
    }

    #[Route('POST', '/disable', name: 'auth.totp.disable')]
    public function disable(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'disable');
    }

    private function handle(ServerRequestInterface $request, string $operation): Response
    {
        if (!defined(JwtService::class . '::TYPE_ACCESS')) {
            return self::reply(['error' => 'Enrollment is not available.'], 503);
        }
        $header = $request->getHeaderLine('Authorization');
        if (strlen($header) > 8200 || preg_match('/\ABearer ([A-Za-z0-9_.-]+)\z/i', $header, $match) !== 1) {
            return self::reply(['error' => 'Authentication required.'], 401);
        }
        try {
            $claims = $this->auth->validateAccessToken($match[1]);
        } catch (AuthException) {
            return self::reply(['error' => 'Authentication required.'], 401);
        }
        $id = filter_var($claims['sub'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $version = $claims['ver'] ?? null;
        if ($id === false || !is_int($version)) {
            return self::reply(['error' => 'Authentication required.'], 401);
        }
        if (!$this->limiter->attempt('api-totp-enroll:' . $id, 10, 600)) {
            return self::reply(['error' => 'Too many requests.'], 429);
        }
        $data = $request->getParsedBody();
        if (!is_array($data)) {
            return self::reply(['error' => 'Invalid enrollment submission.'], 422);
        }
        $result = null;
        if ($operation === 'regenerate' || $operation === 'disable') {
            if (!$this->replay instanceof TotpReplayStoreInterface) {
                return self::reply(['error' => 'TOTP management is not available.'], 503);
            }
            if (is_string($data['password'] ?? null) && is_string($data['code'] ?? null)) {
                $codes = $this->enrollment->manage($id, $version, $data['password'], $data['code'], $operation === 'disable', $this->replay);
                if ($codes !== null) {
                    return $operation === 'disable' ? Response::noContent()->withHeader('Cache-Control', 'no-store')
                        : self::reply(['data' => ['recovery_codes' => $codes]], 200);
                }
            }
        } elseif ($operation === 'confirm') {
            if (is_string($data['setup_token'] ?? null) && is_string($data['code'] ?? null)) {
                $codes = $this->enrollment->confirm($id, $version, $data['setup_token'], $data['code']);
                $result = $codes === null ? null : ['recovery_codes' => $codes];
            }
        } elseif (is_string($data['password'] ?? null) && $data['password'] !== '' && strlen($data['password']) <= 72) {
            $result = $this->enrollment->begin($id, $version, $data['password']);
        }
        return $result === null ? self::reply(['error' => 'Two-factor action could not be completed.'], 422)
            : self::reply(['data' => $result], 200);
    }

    /** @param array<string, mixed> $body */
    private static function reply(array $body, int $status): Response
    {
        return Response::json($body, $status)->withHeader('Cache-Control', 'no-store');
    }
}
