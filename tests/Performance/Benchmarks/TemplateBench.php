<?php

declare(strict_types=1);

namespace Tests\Performance\Benchmarks;

use MonkeysLegion\Template\Compiler;
use MonkeysLegion\Template\Loader;
use MonkeysLegion\Template\Parser;
use MonkeysLegion\Template\Renderer;

/**
 * Benchmark template rendering performance.
 */
final class TemplateBench
{
    private Renderer $renderer;
    private string $cacheDir;

    public function __construct()
    {
        $this->cacheDir = sys_get_temp_dir() . '/ml-bench-templates-' . bin2hex(random_bytes(8));
        $parser = new Parser();
        $this->renderer = new Renderer(
            parser: $parser,
            compiler: new Compiler($parser),
            loader: new Loader(__DIR__ . '/templates', $this->cacheDir),
            cacheDir: $this->cacheDir,
        );
    }

    public function __destruct()
    {
        $this->renderer->clearCache();
        rmdir($this->cacheDir);
    }

    /**
     * @Revs(100)
     * @Iterations(10)
     * @Warmup(2)
     */
    public function benchRender10Vars(): void
    {
        $data = ['count' => 10];
        for ($i = 0; $i < 10; $i++) {
            $data["var{$i}"] = "value{$i}";
        }
        $this->renderer->render('simple', $data);
    }

    /**
     * @Revs(50)
     * @Iterations(5)
     * @Warmup(1)
     */
    public function benchRender100Vars(): void
    {
        $data = ['count' => 100];
        for ($i = 0; $i < 100; $i++) {
            $data["var{$i}"] = "value{$i}";
        }
        $this->renderer->render('simple', $data);
    }

    /**
     * @Revs(20)
     * @Iterations(5)
     * @Warmup(1)
     */
    public function benchRenderLoop1000(): void
    {
        $items = array_map(fn ($i) => ['id' => $i, 'name' => "Item {$i}"], range(1, 1000));
        $this->renderer->render('loop', ['items' => $items]);
    }
}
