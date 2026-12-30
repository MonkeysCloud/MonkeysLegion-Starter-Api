<?php

declare(strict_types=1);

namespace Tests\Unit\Controller;

use App\Controller\Api\AuthController;
use App\Dto\CreateUserRequest;
use App\Entity\User;
use App\Repository\UserRepository;
use App\Service\UserService;
use Laminas\Diactoros\ServerRequest;
use MonkeysLegion\Auth\Service\AuthService;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Service\PasswordHasher;
use MonkeysLegion\Auth\Storage\InMemoryTokenStorage;
use MonkeysLegion\Auth\Contract\UserProviderInterface;
use MonkeysLegion\Database\Contracts\ConnectionInterface;
use MonkeysLegion\Framework\Auth\DatabaseUserProvider;
use Psr\EventDispatcher\EventDispatcherInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Tests\Support\JsonResponse;
use Tests\Support\TestDatabase;

#[CoversClass(AuthController::class)]
final class AuthControllerTest extends TestCase
{
    private function makeController(
        ?UserRepository $repo = null,
        ?UserService $service = null,
        ?User $account = null,
        ?UserProviderInterface $provider = null,
    ): AuthController {
        $repo = $repo ?? $this->createMock(UserRepository::class);

        if ($service === null) {
            // UserService is final — must construct a real instance
            $service = new UserService(
                $repo,
                $this->createMock(EventDispatcherInterface::class),
                $this->createMock(LoggerInterface::class),
            );
        }

        $users = $this->createStub(UserProviderInterface::class);
        $users->method('findByEmail')->willReturn($account);
        $users->method('findById')->willReturn($account);
        $users->method('incrementTokenVersion')->willReturnCallback(static function () use ($account): void {
            $account?->bumpTokenVersion();
        });
        return new AuthController($repo, $service, new AuthService(
            users: $provider ?? $users,
            hasher: new PasswordHasher(algorithm: PASSWORD_BCRYPT, bcryptCost: 4),
            jwt: new JwtService(bin2hex(random_bytes(32))),
            tokenStorage: new InMemoryTokenStorage(),
        ));
    }

    #[Test]
    public function loginReturns401OnMissingUser(): void
    {
        $this->requireAuthCandidate();
        $controller = $this->makeController();
        $response = $controller->login(new ServerRequest()->withParsedBody(['email' => 'bad@test.com', 'password' => 'password1']));

        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame('Invalid credentials', JsonResponse::stringField(JsonResponse::decode($response), 'error'));
    }

    #[Test]
    public function loginReturns401OnWrongPassword(): void
    {
        $user = new User();
        $user->email = 'test@test.com';
        $user->name = 'Test';
        $user->password_hash = password_hash('correct1', PASSWORD_DEFAULT);

        $this->requireAuthCandidate();
        (new \ReflectionProperty($user, 'id'))->setValue($user, 5);
        $controller = $this->makeController(account: $user);
        $response = $controller->login(new ServerRequest()->withParsedBody(['email' => 'test@test.com', 'password' => 'wrong123']));

        $this->assertSame(401, $response->getStatusCode());
    }

    #[Test]
    public function loginReturns200OnValidCredentials(): void
    {
        $user = new User();
        $user->email = 'test@test.com';
        $user->name = 'Test';
        $user->password_hash = password_hash('correct1', PASSWORD_DEFAULT);

        $this->requireAuthCandidate();
        if (!in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('Requires PDO SQLite.');
        }
        $db = new \PDO('sqlite::memory:');
        $db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, name TEXT, password_hash TEXT, token_version INTEGER)');
        $db->prepare('INSERT INTO users VALUES (5, ?, ?, ?, 1)')->execute([$user->email, $user->name, $user->password_hash]);
        $connection = $this->createStub(ConnectionInterface::class);
        $connection->method('pdo')->willReturn($db);
        $controller = $this->makeController(provider: new DatabaseUserProvider($connection, passwordColumn: 'password_hash'));
        $response = $controller->login(new ServerRequest()->withParsedBody(['email' => 'test@test.com', 'password' => 'correct1']));

        $this->assertSame(200, $response->getStatusCode());
        $pair = JsonResponse::tokens($response);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $request = new ServerRequest();
        $refresh = $controller->refresh($request->withParsedBody(['refresh_token' => $pair['refresh_token']]));
        self::assertSame(200, $refresh->getStatusCode());
        $rotated = JsonResponse::tokens($refresh);
        self::assertNotSame($pair['refresh_token'], $rotated['refresh_token']);
        self::assertSame(204, $controller->logout($request->withHeader('Authorization', 'Bearer ' . $rotated['access_token']))->getStatusCode());
        self::assertSame(401, $controller->refresh($request->withParsedBody(['refresh_token' => $rotated['refresh_token']]))->getStatusCode());
        self::assertSame(2, (int) TestDatabase::query($db, 'SELECT token_version FROM users')->fetchColumn());
        self::assertNotSame($user->password_hash, TestDatabase::query($db, 'SELECT password_hash FROM users')->fetchColumn());
    }

    #[Test]
    public function registerReturns422WhenEmailExists(): void
    {
        $existing = new User();
        $existing->email = 'taken@test.com';
        $existing->name = 'Existing';

        $repo = $this->createMock(UserRepository::class);
        $repo->method('findByEmail')->willReturn($existing);

        $controller = $this->makeController(repo: $repo);
        $response = $controller->register(new CreateUserRequest(
            'taken@test.com',
            'Name',
            'password1',
        ));

        $this->assertSame(422, $response->getStatusCode());
        $details = JsonResponse::arrayField(JsonResponse::decode($response), 'details');
        $this->assertSame('Email already registered', JsonResponse::stringField($details, 'email'));
    }

    #[Test]
    public function registerReturns201OnSuccess(): void
    {
        $newUser = new User();
        $newUser->email = 'new@test.com';
        $newUser->name = 'New';
        $newUser->password_hash = 'hash';

        $ref = new \ReflectionProperty($newUser, 'id');
        $ref->setValue($newUser, 99);

        $repo = $this->createMock(UserRepository::class);
        $repo->method('findByEmail')->willReturn(null);
        $repo->method('persist');

        $service = new UserService(
            $repo,
            $this->createMock(EventDispatcherInterface::class),
            $this->createMock(LoggerInterface::class),
        );

        // Override createUser to return our prepared user
        $controller = $this->makeController($repo, $service);
        $response = $controller->register(new CreateUserRequest(
            'new@test.com',
            'New',
            'password1',
        ));

        $this->assertSame(201, $response->getStatusCode());
        $this->assertSame('new@test.com', JsonResponse::stringField(JsonResponse::data($response), 'email'));
    }

    #[Test]
    public function logoutRequiresABearerToken(): void
    {
        $request = $this->createMock(ServerRequestInterface::class);

        $controller = $this->makeController();
        $response = $controller->logout($request);

        self::assertSame(defined(JwtService::class . '::TYPE_ACCESS') ? 401 : 503, $response->getStatusCode());
    }

    private function requireAuthCandidate(): void
    {
        if (!defined(JwtService::class . '::TYPE_ACCESS')) {
            self::markTestSkipped('Requires the local Auth release candidate.');
        }
    }
}
