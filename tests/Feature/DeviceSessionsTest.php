<?php

declare(strict_types=1);

namespace Tests\Feature;

use LogicException;
use MonkeysLegion\Auth\Contract\TokenFamilyStorageInterface;
use MonkeysLegion\Auth\Contract\TokenStorageInterface;
use MonkeysLegion\Auth\Storage\RedisAuthState;
use MonkeysLegion\Auth\Storage\RedisTokenStorage;
use MonkeysLegion\Auth\Guard\AuthManager;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Router\Router;
use PDO;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Redis;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class DeviceSessionsTest extends FeatureTestCase
{
    private const string AUTH = '/api/v2/auth';
    private const string DEVICES = self::AUTH . '/devices';
    private const string PASSWORD = 'device-fixture-password';
    private const string ALICE = 'alice@example.test';
    private const string BOB = 'bob@example.test';

    /** @var array<string, string> */
    private array $csrfHeaders;
    private ?PDO $database = null;
    private ?RedisTokenStorage $deviceStore = null;

    protected function httpBindings(): array
    {
        if ($this->database === null) {
            return [];
        }
        $connection = $this->createStub(ConnectionInterface::class);
        $connection->method('pdo')->willReturn($this->database);
        $bindings = [ConnectionInterface::class => static fn () => $connection];
        if ($this->deviceStore !== null) {
            $store = $this->deviceStore;
            $bindings[TokenStorageInterface::class] = static fn () => $store;
        }
        return $bindings;
    }

    protected function setUp(): void
    {
        // Each test boots with its own flag, before loading config or resolving services.
    }

    public function testDefaultInstallKeepsDeviceRoutesDisabled(): void
    {
        $this->bootWithFlag(false);
        $this->assertStatus($this->get(self::DEVICES), 404);
        $this->assertStatus($this->deleteRequest(self::DEVICES . '/' . str_repeat('a', 32), $this->csrfHeaders), 404);
    }

    public function testOptInWithoutCompatibleAuthFailsHttpBoot(): void
    {
        if (interface_exists(TokenFamilyStorageInterface::class)) {
            self::markTestSkipped('Checks the current stable Auth package without device sessions.');
        }

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Managed JWT device sessions require an Auth version with token family support.');
        $this->bootWithFlag(true);
    }

    public function testLifecycleUsesStarterDiAndRevokesOnlyTheSelectedFamily(): void
    {
        if (
            !interface_exists(TokenFamilyStorageInterface::class)
            || !in_array('sqlite', PDO::getAvailableDrivers(), true)
        ) {
            $message = 'Requires merged Auth #9 and PDO SQLite (see the JWT device sessions guide).';
            if (getenv('ML_REQUIRE_AUTH_DEVICE_SESSIONS') === '1') {
                self::fail($message);
            }
            self::markTestSkipped($message);
        }

        $redisPort = getenv('ML_DEVICE_TEST_REDIS_PORT');
        if ($redisPort !== false) {
            self::assertTrue(extension_loaded('redis'), 'The requested Redis fixture requires ext-redis.');
            self::assertMatchesRegularExpression('/\A[1-9][0-9]{0,4}\z/', $redisPort);
            $redis = new Redis();
            self::assertTrue($redis->connect('127.0.0.1', (int) $redisPort, 2.0));
            $this->deviceStore = new RedisTokenStorage(new RedisAuthState($redis, 'device-test:' . bin2hex(random_bytes(12)) . ':'));
        }

        $db = $this->database = new PDO('sqlite::memory:');
        $db->exec('CREATE TABLE users (
            id INTEGER PRIMARY KEY, name TEXT, email TEXT, password_hash TEXT, token_version INTEGER
        )');
        $insert = $db->prepare('INSERT INTO users VALUES (?, ?, ?, ?, 1)');
        $passwordHash = password_hash(self::PASSWORD, PASSWORD_BCRYPT);
        $insert->execute([1, 'Alice', self::ALICE, $passwordHash]);
        $insert->execute([2, 'Bob', self::BOB, $passwordHash]);
        $this->bootWithFlag(true);

        $phone = $this->login(self::ALICE, 'Phone');
        $laptop = $this->login(self::ALICE, 'Laptop');
        $other = $this->login(self::BOB, 'Other');
        $phoneHeaders = $this->headers($phone['access_token']);
        $laptopHeaders = $this->headers($laptop['access_token']);
        $otherHeaders = $this->headers($other['access_token']);

        $this->assertStatus($this->get(self::DEVICES, $this->csrfHeaders), 401);
        $this->assertStatus($this->get(self::DEVICES, $this->headers($phone['refresh_token'])), 401);
        $legacy = $this->container->get(JwtService::class)->issueAccessToken(['sub' => 1, 'ver' => 1]);
        $this->assertStatus($this->get(self::DEVICES, $this->headers($legacy)), 401);

        $devices = $this->devices($laptopHeaders);
        self::assertCount(2, $devices);
        $ids = array_column($devices, 'id', 'user_agent');
        self::assertNotSame($ids['Phone'], $ids['Laptop']);
        $otherDevices = $this->devices($otherHeaders);
        self::assertSame(['Other'], array_column($otherDevices, 'user_agent'));

        $phonePath = self::DEVICES . '/' . $ids['Phone'];
        $foreign = $this->deleteRequest($phonePath, $otherHeaders);
        $absent = $this->deleteRequest(self::DEVICES . '/' . str_repeat('a', 32), $otherHeaders);
        $this->assertStatus($foreign, 404);
        self::assertSame((string) $foreign->getBody(), (string) $absent->getBody());
        $this->assertStatus($this->deleteRequest(self::DEVICES . '/invalid', $laptopHeaders), 404);
        $this->assertStatus($this->deleteRequest($phonePath, $this->csrfHeaders), 401);
        $this->assertStatus($this->deleteRequest($phonePath, [
            'Authorization' => $laptopHeaders['Authorization'],
        ]), 419);

        $rotated = $this->refresh($phone['refresh_token']);
        $this->assertStatus($rotated, 200);
        $rotatedPhone = json_decode((string) $rotated->getBody(), true, flags: JSON_THROW_ON_ERROR)['data']['tokens'];
        self::assertSame($ids['Phone'], array_column($this->devices($phoneHeaders), 'id', 'user_agent')['Phone']);

        $guard = $this->container->get(AuthManager::class)->guard('jwt');
        $phoneRequest = $this->createRequest('GET', self::DEVICES, $phoneHeaders);
        self::assertNotNull($guard->authenticate($phoneRequest));
        $revoked = $this->deleteRequest($phonePath, $laptopHeaders);
        $this->assertStatus($revoked, 204);
        self::assertSame('', (string) $revoked->getBody());
        self::assertStringContainsString('no-store', $revoked->getHeaderLine('Cache-Control'));
        self::assertNull($guard->authenticate($phoneRequest));
        $this->assertStatus($this->deleteRequest($phonePath, $laptopHeaders), 404);
        $this->assertStatus($this->get(self::DEVICES, $this->headers($rotatedPhone['access_token'])), 401);
        $this->assertStatus($this->refresh($rotatedPhone['refresh_token']), 401);
        self::assertSame([$ids['Laptop']], array_column($this->devices($laptopHeaders), 'id'));
        self::assertSame($otherDevices, $this->devices($otherHeaders));
        self::assertSame(1, (int) $db->query('SELECT token_version FROM users WHERE id = 1')->fetchColumn());

        $this->assertStatus($this->refresh($laptop['refresh_token']), 200);
        $this->assertStatus($this->postParsedJson(self::AUTH . '/logout', [], $laptopHeaders), 204);
        $this->assertStatus($this->get(self::DEVICES, $laptopHeaders), 401);
        self::assertSame(2, (int) $db->query('SELECT token_version FROM users WHERE id = 1')->fetchColumn());
        self::assertSame($otherDevices, $this->devices($otherHeaders));
    }

    private function bootWithFlag(bool $enabled): void
    {
        $value = $enabled ? 'true' : 'false';
        putenv('AUTH_DEVICE_SESSIONS_ENABLED=' . $value);
        $_ENV['AUTH_DEVICE_SESSIONS_ENABLED'] = $value;
        parent::setUp();

        // Test-only route to obtain the real synchronizer token from the active HTTP session.
        $this->container->get(Router::class)->get('/fixture-device-csrf', static function (
            ServerRequestInterface $request,
        ): Response {
            return Response::json(['token' => $request->getAttribute('session')->token()]);
        });
        $response = $this->get('/fixture-device-csrf');
        $this->assertStatus($response, 200);
        $setCookie = $response->getHeaderLine('Set-Cookie');
        self::assertSame(1, preg_match('/^ml_session=([a-f0-9]{40});/', $setCookie, $cookie));
        $body = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        $this->csrfHeaders = ['Cookie' => 'ml_session=' . $cookie[1], 'X-CSRF-Token' => $body['token']];
    }

    /** @return array<string, string> */
    private function headers(string $token): array
    {
        return $this->csrfHeaders + ['Authorization' => 'Bearer ' . $token];
    }

    /** @return array{access_token: string, refresh_token: string} */
    private function login(string $email, string $agent): array
    {
        $response = $this->postParsedJson(
            self::AUTH . '/login',
            ['email' => $email, 'password' => self::PASSWORD],
            $this->csrfHeaders + ['User-Agent' => $agent],
        );
        $this->assertStatus($response, 200);
        return json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR)['data']['tokens'];
    }

    private function refresh(string $token): ResponseInterface
    {
        return $this->postParsedJson(self::AUTH . '/refresh', ['refresh_token' => $token], $this->csrfHeaders);
    }

    /**
     * @param array<string, string> $headers
     * @return list<array{id: string, created_at: int, last_refreshed_at: int, expires_at: int, user_agent: ?string}>
     */
    private function devices(array $headers): array
    {
        $response = $this->get(self::DEVICES, $headers);
        $this->assertStatus($response, 200);
        self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
        $devices = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR)['data'];
        foreach ($devices as $device) {
            self::assertEqualsCanonicalizing(
                ['id', 'created_at', 'last_refreshed_at', 'expires_at', 'user_agent'],
                array_keys($device),
            );
        }
        return $devices;
    }

    /**
     * @param array<string, string> $body
     * @param array<string, string> $headers
     */
    private function postParsedJson(string $path, array $body, array $headers): ResponseInterface
    {
        // The worker handler accepts a PSR-7 request; production adapters parse the incoming body.
        return $this->dispatch($this->createRequest('POST', $path, $headers + ['Content-Type' => 'application/json'])
            ->withParsedBody($body));
    }

    protected function dispatch(ServerRequestInterface $request): ResponseInterface
    {
        if (preg_match('/^ml_session=([a-f0-9]{40})$/', $request->getHeaderLine('Cookie'), $cookie) === 1) {
            $request = $request->withCookieParams(['ml_session' => $cookie[1]]);
        }
        return parent::dispatch($request);
    }
}
