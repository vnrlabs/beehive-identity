<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Support\ServiceProvider;
use Laravel\Sanctum\Sanctum;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ProblemMappingRegistry;

final class IdentityServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/identity.php', 'identity');
    }

    public function boot(): void
    {
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'identity');
        $this->callAfterResolving(ProblemMappingRegistry::class, static function (ProblemMappingRegistry $registry): void {
            $registry->register(
                AuthenticationRejected::class,
                401,
                AuthenticationRejected::FAILURE_CODE,
                AuthenticationRejected::TITLE_KEY,
            );
        });

        $guard = $this->app['config']->get('identity.sanctum_guard');
        if (class_exists(Sanctum::class) && is_string($guard) && $guard !== '' && $guard !== '0'
            && $this->app['config']->get("auth.guards.{$guard}.driver") === 'sanctum') {
            $this->app->scoped(TokenAuthenticationService::class, fn ($app): TokenAuthenticationService => new TokenAuthenticationService(
                $app->make(ConfiguredAuthentication::class),
                $app->make(PrincipalMapping::class),
                $app->make(AuthenticationLifecycle::class),
                $app['config'],
                $guard,
            ));
        }
    }
}
