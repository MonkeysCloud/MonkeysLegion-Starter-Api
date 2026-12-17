<?php

declare(strict_types=1);

namespace Tests\Unit\Controller;

use App\Controller\Api\AccountActionController;
use App\Job\SendAccountActionJob;
use App\Service\StarterAccountService;
use Laminas\Diactoros\ServerRequest;
use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Service\AccountAction;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Mail\Message;
use MonkeysLegion\Mail\TransportInterface;
use MonkeysLegion\Mlc\Config;
use MonkeysLegion\Queue\Contracts\QueueDispatcherInterface;
use PDO;
use PHPUnit\Framework\TestCase;

final class AccountActionControllerTest extends TestCase
{
    public function testRequestQueuesPrivateDeliveryThenCodeConfirmsOnce(): void
    {
        if (!class_exists(AccountAction::class) || !in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('Requires the Phase 3 Auth candidate and SQLite.');
        }
        $db = new PDO('sqlite::memory:');
        $db->exec('CREATE TABLE auth_account_actions (digest TEXT PRIMARY KEY, purpose TEXT, subject TEXT, expires_at INT)');
        $db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, token_version INT, email_verified_at TEXT, updated_at TEXT)');
        $db->exec("INSERT INTO users (id, email, token_version) VALUES (1, 'member@example.test', 1)");
        $connection = $this->createStub(ConnectionInterface::class);
        $connection->method('pdo')->willReturn($db);
        $accounts = new StarterAccountService($connection, new PasswordHasher(algorithm: PASSWORD_BCRYPT, bcryptCost: 4));
        $jobs = [];
        $queue = $this->createMock(QueueDispatcherInterface::class);
        $queue->expects(self::exactly(2))->method('dispatch')->willReturnCallback(static function (SendAccountActionJob $job) use (&$jobs): void {
            $jobs[] = $job;
        });
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter->expects(self::exactly(7))->method('attempt')->willReturnOnConsecutiveCalls(true, true, true, true, true, true, false);
        $config = new Config(['queue' => ['default' => 'database'], 'mail' => ['driver' => 'smtp', 'from' => ['address' => 'help@example.test']]]);
        $controller = new AccountActionController($accounts, $queue, $limiter, $config);
        $request = new ServerRequest();
        $known = $controller->requestEmail($request->withParsedBody(['email' => 'member@example.test']));
        $unknown = $controller->requestEmail($request->withParsedBody(['email' => 'other@example.test']));
        self::assertSame(202, $known->getStatusCode());
        self::assertSame(202, $unknown->getStatusCode());
        self::assertSame((string) $known->getBody(), (string) $unknown->getBody());
        self::assertSame(0, (int) $db->query('SELECT COUNT(*) FROM auth_account_actions')->fetchColumn());

        $token = null;
        $mail = $this->createMock(TransportInterface::class);
        $mail->expects(self::once())->method('send')->willReturnCallback(static function (Message $message) use (&$token): void {
            self::assertSame('member@example.test', $message->getTo());
            self::assertSame(1, preg_match('/\b[a-f0-9]{64}\b/', $message->getContent(), $match));
            $token = $match[0];
        });
        foreach ($jobs as $job) {
            $job->deliver($accounts, $mail, $config);
        }
        self::assertIsString($token);
        self::assertStringNotContainsString($token, (string) $known->getBody());
        $confirmation = $request->withParsedBody(['token' => $token]);
        self::assertSame(200, $controller->confirmEmail($confirmation)->getStatusCode());
        self::assertSame(422, $controller->confirmEmail($confirmation)->getStatusCode());
        self::assertSame(429, $controller->confirmEmail($confirmation)->getStatusCode());
    }
}
