<?php

declare(strict_types=1);

namespace App\Support;

use Psr\Container\ContainerInterface;
use TypeError;

/** Resolves a container binding and checks its type at the DI boundary. */
final class TypedService
{
    /**
     * @template T of object
     * @param class-string<T> $type
     * @param string|null $id Binding key when it differs from the requested type.
     * @return ($nullable is true ? T|null : T)
     */
    public static function get(
        ContainerInterface $container,
        string $type,
        bool $nullable = false,
        ?string $id = null,
    ): ?object {
        $id ??= $type;
        $service = $container->get($id);
        if ($nullable && $service === null) {
            return null;
        }
        if (!$service instanceof $type) {
            throw new TypeError(sprintf('Container binding %s must resolve to %s, got %s.', $id, $type, get_debug_type($service)));
        }

        return $service;
    }
}
