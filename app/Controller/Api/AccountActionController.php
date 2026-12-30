<?php

declare(strict_types=1);

namespace App\Controller\Api;

use App\Job\SendAccountActionJob;
use App\Service\StarterAccountService;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Queue\Contracts\QueueDispatcherInterface;
use MonkeysLegion\Router\Attributes\Route;
use MonkeysLegion\Router\Attributes\RoutePrefix;
use Psr\Http\Message\ServerRequestInterface;

#[RoutePrefix('/api/v2/account-actions')]
final readonly class AccountActionController
{
    public function __construct(
        private StarterAccountService $accounts,
        private QueueDispatcherInterface $queue,
        private RateLimiterInterface $limiter,
        private Config $config,
    ) {
    }

    #[Route('POST', '/password/request', name: 'account.password.request')]
    public function requestPassword(ServerRequestInterface $request): Response
    {
        return $this->canDeliver() && $this->accounts->canIssueSignedPasswordReset()
            ? $this->requestAction($request, AccountAction::ResetPassword)
            : self::reply('Account actions are not available.', 503);
    }

    #[Route('POST', '/email/request', name: 'account.email.request')]
    public function requestEmail(ServerRequestInterface $request): Response
    {
        return $this->canDeliver() ? $this->requestAction($request, AccountAction::VerifyEmail)
            : self::reply('Account actions are not available.', 503);
    }

    #[Route('POST', '/email/confirm', name: 'account.email.confirm')]
    public function confirmEmail(ServerRequestInterface $request): Response
    {
        if (!class_exists(AccountAction::class)) {
            return self::reply('Account actions are not available.', 503);
        }
        if (!$this->allow($request, 'confirm', 20)) {
            return self::reply('Too many requests.', 429);
        }
        $body = $request->getParsedBody();
        $token = is_array($body) ? ($body['token'] ?? null) : null;
        return is_string($token) && $this->accounts->verifyEmail($token)
            ? self::reply('Email verified.', 200) : self::reply('Invalid or expired code.', 422);
    }

    #[Route('POST', '/password/confirm', name: 'account.password.confirm')]
    public function confirmPassword(ServerRequestInterface $request): Response
    {
        if (!class_exists(AccountAction::class)) {
            return self::reply('Account actions are not available.', 503);
        }
        if (!$this->allow($request, 'confirm', 20)) {
            return self::reply('Too many requests.', 429);
        }
        $body = $request->getParsedBody();
        $token = is_array($body) ? ($body['token'] ?? null) : null;
        $password = is_array($body) ? ($body['password'] ?? null) : null;
        if (!is_string($token) || !is_string($password) || strlen($password) > 72 || strlen($password) < 8) {
            return self::reply('Invalid code or password.', 422);
        }
        try {
            $changed = $this->accounts->resetPassword($token, $password);
        } catch (\InvalidArgumentException) {
            return self::reply('Invalid code or password.', 422);
        }
        return $changed ? self::reply('Password updated.', 200) : self::reply('Invalid code or password.', 422);
    }

    private function requestAction(ServerRequestInterface $request, AccountAction $action): Response
    {
        if (!$this->allow($request, 'request', 10)) {
            return self::reply('Too many requests.', 429);
        }
        $body = $request->getParsedBody();
        $email = is_array($body) ? ($body['email'] ?? null) : null;
        if (is_string($email) && strlen($email) <= 254) {
            $email = strtolower(trim($email));
            if (filter_var($email, FILTER_VALIDATE_EMAIL)
                && $this->limiter->attempt('account-mail:' . $action->value . ':' . hash('sha256', $email), 3, 1800)) {
                // Resolve the account only in the worker, not in the public request.
                $this->queue->dispatch(new SendAccountActionJob($email, $action->value));
            }
        }
        return self::reply('If the account is eligible, a code will be sent.', 202);
    }

    private function canDeliver(): bool
    {
        return class_exists(AccountAction::class)
            && in_array($this->config->getString('queue.default'), ['database', 'redis'], true)
            && in_array($this->config->getString('mail.driver'), ['smtp', 'sendmail', 'mailgun', 'monkeysmail'], true);
    }

    private function allow(ServerRequestInterface $request, string $operation, int $limit): bool
    {
        $ip = $request->getAttribute('client_ip') ?? $request->getServerParams()['REMOTE_ADDR'] ?? null;
        $key = is_string($ip) ? inet_pton($ip) : false;
        return $this->limiter->attempt('account-actions:' . $operation . ':' . ($key === false ? 'unknown' : bin2hex($key)), $limit, 60);
    }

    private static function reply(string $message, int $status): Response
    {
        return Response::json(['message' => $message], $status)->withHeader('Cache-Control', 'no-store');
    }
}
