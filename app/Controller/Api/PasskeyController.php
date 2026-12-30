<?php

declare(strict_types=1);

namespace App\Controller\Api;

use App\Service\ApiPasskeys;
use JsonException;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Exception\AuthException;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Router\Attributes\Route;
use MonkeysLegion\Router\Attributes\RoutePrefix;
use MonkeysLegion\WebAuthn\Exception\WebAuthnException;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Throwable;

#[RoutePrefix('/api/v2/auth/passkeys')]
final readonly class PasskeyController
{
    public function __construct(
        private Config $config,
        private ApiPasskeys $passkeys,
        private AuthService $auth,
        private RateLimiterInterface $limiter,
        private LoggerInterface $logger,
    ) {
    }

    #[Route('POST', '/login/options', name: 'auth.passkeys.login.options')]
    public function loginOptions(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'login-options');
    }

    #[Route('POST', '/login/finish', name: 'auth.passkeys.login.finish')]
    public function loginFinish(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'login-finish');
    }

    #[Route('POST', '/enroll/options', name: 'auth.passkeys.enroll.options')]
    public function enrollOptions(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'enroll-options');
    }

    #[Route('POST', '/enroll/finish', name: 'auth.passkeys.enroll.finish')]
    public function enrollFinish(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'enroll-finish');
    }

    #[Route('POST', '/list', name: 'auth.passkeys.list')]
    public function list(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'list');
    }

    #[Route('POST', '/remove', name: 'auth.passkeys.remove')]
    public function remove(ServerRequestInterface $request): Response
    {
        return $this->handle($request, 'remove');
    }

    private function handle(ServerRequestInterface $request, string $operation): Response
    {
        if (!$this->config->getBool('passkeys.enabled', false)) {
            return self::reject('Not found.', 404);
        }
        try {
            $origin = $this->passkeys->origin();
            if ($origin === null) {
                return self::reject('Passkeys unavailable.', 503);
            }
            if ($request->getHeader('Origin') !== [$origin] || $request->hasHeader('Cookie')) {
                return self::reject('Request origin not allowed.', 403);
            }
            if (strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'))[0])) !== 'application/json') {
                return self::reject('JSON required.', 415);
            }
            $body = $request->getBody();
            $raw = '';
            while (!$body->eof() && strlen($raw) <= 65536) {
                $chunk = $body->read(min(8192, 65537 - strlen($raw)));
                if ($chunk === '') {
                    break;
                }
                $raw .= $chunk;
            }
            $input = strlen($raw) <= 65536 && $body->eof() ? json_decode($raw, true, 12, JSON_THROW_ON_ERROR) : null;
            if (!is_array($input)) {
                return self::reject('Invalid request.', 422);
            }
            $ip = $request->getAttribute('client_ip', $request->getServerParams()['REMOTE_ADDR'] ?? null);
            $packed = is_string($ip) ? inet_pton($ip) : false;
            if (!$this->limiter->attempt('api-passkeys:ip:' . ($packed === false ? 'unknown' : bin2hex($packed)), 40, 60)) {
                return self::reject('Too many requests.', 429);
            }
            if ($operation === 'login-options') {
                $email = strtolower(trim(self::field($input, 'email', 254) ?? ''));
                if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    return self::reject('Invalid request.', 422);
                }
                if (!$this->limiter->attempt('api-passkeys:email:' . hash('sha256', $email), 10, 60)) {
                    return self::reject('Too many requests.', 429);
                }
                return self::reply($this->passkeys->beginLogin($email));
            }
            $actor = $operation === 'login-finish' ? null : $this->actor($request);
            if ($operation !== 'login-finish' && $actor === null) {
                return self::reject('Managed bearer authentication required.', 401);
            }
            if ($actor !== null && !$this->limiter->attempt('api-passkeys:account:' . $actor[0] . ':' . $operation, 8, 60)) {
                return self::reject('Too many requests.', 429);
            }
            if ($actor === null || str_ends_with($operation, '-finish')) {
                $ticket = self::field($input, 'ticket', 64) ?? '';
                $registration = $operation === 'enroll-finish';
                $credential = self::credential($input['credential'] ?? null, $origin, $registration);
                if (!preg_match('/\A[a-f0-9]{64}\z/', $ticket) || $credential === null) {
                    return self::reject('Invalid request.', 422);
                }
                $result = $registration && $actor !== null ? $this->passkeys->finishEnrollment($actor, $ticket, $credential)
                    : $this->passkeys->finishLogin($ticket, $credential);
            } else {
                $password = self::field($input, 'password', 72);
                $code = self::field($input, 'code', 6) ?? '';
                $id = $operation === 'remove' ? self::field($input, 'id', 1364) : null;
                $rawId = $id !== null ? base64_decode($id, true) : false;
                if ($password === null || ($operation === 'remove' && ($rawId === false || base64_encode($rawId) !== $id))) {
                    return self::reject('Invalid request.', 422);
                }
                $result = $operation === 'enroll-options' ? $this->passkeys->beginEnrollment($actor, $password)
                    : $this->passkeys->manage($actor, $password, $code, $rawId === false ? null : $rawId);
            }
            if ($result === null) {
                return self::reject('Passkey request was not accepted.', 401);
            }
            if ($operation === 'login-finish' || $operation === 'enroll-finish' || $operation === 'remove') {
                $this->logger->info('API passkey operation succeeded', ['operation' => $operation]);
            }
            return self::reply($result);
        } catch (WebAuthnException|AuthException) {
            return self::reject('Passkey request was not accepted.', 401);
        } catch (JsonException|\InvalidArgumentException|\TypeError) {
            return self::reject('Invalid request.', 422);
        } catch (Throwable) {
            $this->logger->warning('API passkey operation unavailable', ['operation' => $operation]);
            return self::reject('Passkeys unavailable.', 503);
        }
    }

    /** @return array{int, int, non-empty-string}|null User ID, account version, and device family. */
    private function actor(ServerRequestInterface $request): ?array
    {
        $header = $request->getHeaderLine('Authorization');
        if (strlen($header) > 8200 || !preg_match('/\ABearer ([A-Za-z0-9_.-]+)\z/i', $header, $match)) {
            return null;
        }
        $claims = $this->auth->validateAccessToken($match[1]);
        $id = filter_var($claims['sub'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $version = $claims['ver'] ?? null;
        $family = $claims['device_family'] ?? null;
        return $id !== false && is_int($version) && is_string($family) && $family !== '' ? [$id, $version, $family] : null;
    }

    /** @return array<string, string>|null */
    private static function credential(mixed $input, string $origin, bool $registration): ?array
    {
        if (!is_array($input)) {
            return null;
        }
        $limits = ['id' => 1364, 'clientDataJSON' => 8192] + ($registration ? ['attestationObject' => 49152]
            : ['authenticatorData' => 8192, 'signature' => 2048, 'userHandle' => 128]);
        $result = [];
        foreach ($limits as $key => $limit) {
            if ($key === 'userHandle' && !isset($input[$key])) {
                continue;
            }
            $value = self::field($input, $key, $limit);
            if ($value === null || !preg_match('/\A[A-Za-z0-9_-]+\z/', $value)) {
                return null;
            }
            $result[$key] = $value;
        }
        $json = base64_decode(strtr($result['clientDataJSON'], '-_', '+/'), true);
        $data = $json === false ? null : json_decode($json, true, 12, JSON_THROW_ON_ERROR);
        return is_array($data) && ($data['origin'] ?? null) === $origin
            && ($data['crossOrigin'] ?? false) === false && !array_key_exists('topOrigin', $data) ? $result : null;
    }

    /** @param array<array-key, mixed> $data */
    private static function field(array $data, string $key, int $limit): ?string
    {
        $value = $data[$key] ?? null;
        return is_string($value) && $value !== '' && strlen($value) <= $limit && !str_contains($value, "\0") ? $value : null;
    }

    /** @param array<array-key, mixed> $data */
    private static function reply(array $data): Response
    {
        return Response::json(['data' => $data])->withHeader('Cache-Control', 'no-store');
    }

    private static function reject(string $error, int $status): Response
    {
        return Response::json(['error' => $error], $status)->withHeader('Cache-Control', 'no-store');
    }
}
