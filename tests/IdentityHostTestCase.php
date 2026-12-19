<?php

declare(strict_types=1);

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Bootstrap\BootProviders;
use PHPUnit\Framework\TestCase;

abstract class IdentityHostTestCase extends TestCase
{
    protected function inHost(Closure $check, ?Closure $beforeBoot = null, ?Closure $configure = null): void
    {
        $builder = Application::configure(getcwd());
        $configure?->__invoke($builder);
        $app = $builder->create();
        if ($beforeBoot !== null) {
            $app->beforeBootstrapping(BootProviders::class, $beforeBoot);
        }
        try {
            $app->make(Kernel::class)->bootstrap();
            $check($app);
        } finally {
            restore_exception_handler();
            restore_error_handler();
        }
    }
}
