<?php

declare(strict_types=1);

namespace App\Job;

use App\Service\StarterAccountService;
use App\Support\TypedService;
use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Mail\Message;
use MonkeysLegion\Mail\TransportInterface;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Queue\Contracts\DispatchableJobInterface;

/** The queue carries the recipient and action, never the raw credential. */
final readonly class SendAccountActionJob implements DispatchableJobInterface
{
    public function __construct(private string $email, private string $purpose)
    {
    }

    public function handle(): void
    {
        $container = Container::instance();
        $this->deliver(
            TypedService::get($container, StarterAccountService::class),
            TypedService::get($container, TransportInterface::class),
            TypedService::get($container, Config::class),
        );
    }

    public function deliver(StarterAccountService $accounts, TransportInterface $mail, Config $config): void
    {
        $from = $config->getString('mail.from.address', '') ?? '';
        if (!filter_var($from, FILTER_VALIDATE_EMAIL) || !filter_var($this->email, FILTER_VALIDATE_EMAIL)) {
            throw new \InvalidArgumentException('Account action mail requires valid sender and recipient addresses.');
        }
        $action = AccountAction::from($this->purpose);
        $resetUrl = $action === AccountAction::ResetPassword ? self::resetUrl($config) : null;
        $token = $accounts->issueForEmail($action, $this->email);
        if ($token === null) {
            return;
        }
        $subject = match ($action) {
            AccountAction::VerifyEmail => 'Verify your email address',
            AccountAction::ResetPassword => 'Reset your password',
        };
        $target = $resetUrl === null ? $token : $resetUrl . '#token=' . rawurlencode($token);
        $instructions = $resetUrl === null ? 'Enter this code in the app to complete your request.'
            : 'Open this link in the app to reset your password.';
        $delivery = $resetUrl === null ? $target : '<a href="'
            . htmlspecialchars($target, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
            . '">Reset your password</a>';
        $message = new Message(
            to: $this->email,
            subject: $subject,
            content: "{$instructions} It expires in 30 minutes.\n\n{$delivery}\n\nIgnore this message if you did not request it.",
        );
        $message->setFrom($from);
        $mail->send($message);
    }

    private static function resetUrl(Config $config): ?string
    {
        $url = $config->getString('account_actions.password_reset_url', '') ?? '';
        if ($url === '') {
            return null;
        }
        if (!str_starts_with($url, 'https://') || filter_var($url, FILTER_VALIDATE_URL) === false
            || strpbrk($url, '?#') !== false || parse_url($url, PHP_URL_USER) !== null) {
            throw new \InvalidArgumentException('PASSWORD_RESET_URL must be an HTTPS URL without credentials, query, or fragment.');
        }
        return $url;
    }
}
