<?php

declare(strict_types=1);

namespace Tests\Performance\Benchmarks;

use MonkeysLegion\Entity\Attributes\Field;
use MonkeysLegion\Query\Repository\EntityHydrator;

/**
 * Benchmark entity hydration performance.
 *
 * @phpstan-type UserRow array{id: int, name: string, email: string, active: int}
 */
final class QueryBench
{
    private EntityHydrator $hydrator;

    /** @var list<UserRow> */
    private array $rows1;

    /** @var list<UserRow> */
    private array $rows10;

    /** @var list<UserRow> */
    private array $rows100;

    public function __construct()
    {
        $this->hydrator = new EntityHydrator();

        $this->rows1 = $this->makeRows(1);
        $this->rows10 = $this->makeRows(10);
        $this->rows100 = $this->makeRows(100);
    }

    /**
     * @Revs(100)
     * @Iterations(10)
     * @Warmup(2)
     */
    public function benchHydrate1(): void
    {
        $this->hydrateRows($this->rows1);
    }

    /**
     * @Revs(100)
     * @Iterations(10)
     * @Warmup(2)
     */
    public function benchHydrate10(): void
    {
        $this->hydrateRows($this->rows10);
    }

    /**
     * @Revs(50)
     * @Iterations(5)
     * @Warmup(1)
     */
    public function benchHydrate100(): void
    {
        $this->hydrateRows($this->rows100);
    }

    /** @param list<UserRow> $rows */
    private function hydrateRows(array $rows): void
    {
        foreach ($rows as $row) {
            $this->hydrator->hydrate(BenchUser::class, $row);
        }
    }

    /** @return list<UserRow> */
    private function makeRows(int $count): array
    {
        $rows = [];
        for ($i = 1; $i <= $count; $i++) {
            $rows[] = [
                'id'    => $i,
                'name'  => "User {$i}",
                'email' => "user{$i}@example.com",
                'active' => 1,
            ];
        }
        return $rows;
    }
}

// ── Fixture Entity ────────────────────────────────────────────

final class BenchUser
{
    #[Field(type: 'int')]
    public int $id;

    #[Field(type: 'string')]
    public string $name;

    #[Field(type: 'string')]
    public string $email;

    #[Field(type: 'boolean')]
    public bool $active;
}
