<?php

declare(strict_types=1);

namespace App\Job;

use App\Service\StarterAccountService;
use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Mail\Message;
use MonkeysLegion\Mail\TransportInterface;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\DI\Container;
use MonkeysLegion\Queue\Contracts\DispatchableJobInterface;

/** The queue carries the recipient and action, never the raw credential. */
final readonly class SendAccountActionJob implements DispatchableJobInterface
{
    public function __construct(private string $email, private string $purpose) {}

    public function handle(): void
    {
        $container = Container::instance();
        $this->deliver($container->get(StarterAccountService::class), $container->get(TransportInterface::class), $container->get(Config::class));
    }

    public function deliver(StarterAccountService $accounts, TransportInterface $mail, Config $config): void
    {
        $from = $config->getString('mail.from.address', '') ?? '';
        if (!filter_var($from, FILTER_VALIDATE_EMAIL) || !filter_var($this->email, FILTER_VALIDATE_EMAIL)) {
            throw new \InvalidArgumentException('Account action mail requires valid sender and recipient addresses.');
        }
        $action = AccountAction::from($this->purpose);
        $token = $accounts->issueForEmail($action, $this->email);
        if ($token === null) {
            return;
        }
        $subject = match ($action) {
            AccountAction::VerifyEmail => 'Verify your email address',
            AccountAction::ResetPassword => 'Reset your password',
        };
        $message = new Message(to: $this->email, subject: $subject,
            content: "Enter this code in the app to complete your request. It expires in 30 minutes.\n\n{$token}\n\nIgnore this message if you did not request it.");
        $message->setFrom($from);
        $mail->send($message);
    }
}
