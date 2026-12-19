<?php

declare(strict_types=1);

use Composer\InstalledVersions;
use Illuminate\Auth\SessionGuard;
use Illuminate\Foundation\Application;
use VnrLabs\Beehive\Identity\IdentityServiceProvider;
use VnrLabs\Beehive\Identity\TokenAuthenticationService;

require_once __DIR__.'/IdentityHostTestCase.php';

final class IdentityInstallTest extends IdentityHostTestCase
{
    public function test_clean_host_discovers_identity_without_a_local_account_store(): void
    {
        $packages = array_values(array_filter(InstalledVersions::getInstalledPackages(), static fn (string $package): bool => str_starts_with($package, 'vnrlabs/')));
        sort($packages);
        self::assertSame(['vnrlabs/identity', 'vnrlabs/platform-contracts', 'vnrlabs/platform-foundation', 'vnrlabs/platform-hook-contracts'], $packages);
        self::assertSame(getenv('IDENTITY_TEST_SANCTUM') === '1', InstalledVersions::isInstalled('laravel/sanctum'));

        $this->inHost(function (Application $app): void {
            self::assertCount(1, $app->getProviders(IdentityServiceProvider::class));
            self::assertFalse($app->bound(TokenAuthenticationService::class));
            $app['config']->set([
                'auth.guards.fixture' => ['driver' => 'session', 'provider' => 'fixture'],
                'auth.providers.fixture' => ['driver' => 'database', 'table' => 'users'],
                'database.default' => 'sqlite',
                'database.connections.sqlite.database' => ':memory:',
                'session.driver' => 'array',
            ]);
            self::assertInstanceOf(SessionGuard::class, $app['auth']->guard('fixture'));
            self::assertSame([], $app['migrator']->paths());
            self::assertFalse($app['db']->connection()->getSchemaBuilder()->hasTable('users'));
            self::assertFalse($app->resolved('mail.manager'));
        });
    }
}
