<?php

declare(strict_types=1);

namespace Tests\Performance\Benchmarks;

use MonkeysLegion\Validation\Attributes\Email;
use MonkeysLegion\Validation\Attributes\NotBlank;
use MonkeysLegion\Validation\Attributes\Range;
use MonkeysLegion\Validation\Attributes\Type;
use MonkeysLegion\Validation\Attributes\Url;
use MonkeysLegion\Validation\Validator;

/**
 * Benchmark DTO validation performance.
 */
final class ValidationBench
{
    private Validator $validator;
    private ValidationData5 $data5;
    private ValidationData10 $data10;
    private ValidationData20 $data20;
    private \stdClass $empty;

    public function __construct()
    {
        $this->validator = new Validator();
        $this->data5 = new ValidationData5();
        $this->data10 = new ValidationData10();
        $this->data20 = new ValidationData20();
        $this->empty = new \stdClass();
    }

    /**
     * @Revs(100)
     * @Iterations(10)
     * @Warmup(2)
     */
    public function benchValidate5Fields(): void
    {
        $this->validator->validate($this->data5);
    }

    /**
     * @Revs(100)
     * @Iterations(10)
     * @Warmup(2)
     */
    public function benchValidate10Fields(): void
    {
        $this->validator->validate($this->data10);
    }

    /**
     * @Revs(50)
     * @Iterations(5)
     * @Warmup(1)
     */
    public function benchValidate20Fields(): void
    {
        $this->validator->validate($this->data20);
    }

    /**
     * @Revs(100)
     * @Iterations(10)
     * @Warmup(2)
     */
    public function benchValidateEmpty(): void
    {
        $this->validator->validate($this->empty);
    }
}

class ValidationData5
{
    #[NotBlank]
    public string $name = 'John Doe';

    #[Email]
    public string $email = 'john@example.com';

    #[Range(min: 18, max: 120)]
    public int $age = 30;

    #[NotBlank]
    public string $city = 'NYC';

    #[NotBlank]
    public string $phone = '555-1234';
}

class ValidationData10 extends ValidationData5
{
    #[NotBlank]
    public string $address = '123 Main St';

    #[NotBlank]
    public string $zip = '10001';

    #[NotBlank]
    public string $country = 'USA';

    #[NotBlank]
    public string $company = 'Acme Inc';

    #[Url]
    public string $website = 'https://example.com';
}

final class ValidationData20 extends ValidationData10
{
    #[NotBlank]
    public string $bio = 'Software developer';

    #[NotBlank]
    public string $twitter = '@johndoe';

    #[NotBlank]
    public string $github = 'johndoe';

    #[NotBlank]
    public string $linkedin = 'johndoe';

    #[Range(min: 0, max: 1_000_000)]
    public int $salary = 75000;

    #[Range(min: 0, max: 1_000_000)]
    public int $bonus = 5000;

    #[NotBlank]
    public string $startDate = '2024-01-15';

    #[NotBlank]
    public string $department = 'Engineering';

    #[NotBlank]
    public string $level = 'Senior';

    #[Type('bool')]
    public bool $remote = true;
}
