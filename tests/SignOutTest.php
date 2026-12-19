<?php

declare(strict_types=1);

use Illuminate\Auth\Access\Response as AuthorizationResponse;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Laravel\Sanctum\PersonalAccessToken;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\HttpFoundation\Response;
use VnrLabs\Beehive\Identity\Http\Middleware\PublishPrincipal;
use VnrLabs\Beehive\Identity\SessionAuthenticationService;
use VnrLabs\Beehive\Identity\TokenAuthenticationService;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ExceptionProblemMapper;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/Fixtures/LifecycleHookFixture.php';
require_once __DIR__.'/Fixtures/SessionHost.php';

final class SignOutTest extends IdentityHostTestCase
{
    public function test_successful_session_sign_out_survives_a_throwing_observer_and_next_guest_is_empty(): void
    {
        $this->inHost(function (Application $app): void {
            SessionHost::configure($app);
            $hooks = new LifecycleHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $read = $app->make(PrincipalContext::class);
            $service = $app->make(SessionAuthenticationService::class);
            $service->login('web', SessionHost::CREDENTIALS);
            $failure = new RuntimeException('fixture logout observer');
            $hooks->observe = static function (string $name) use ($app, $read, $failure): void {
                if ($name === 'identity.logout.before') {
                    self::assertTrue($app['auth']->guard('web')->check());
                    self::assertSame('41', $read->principal()->subject);
                }
                if ($name === 'identity.logout.after') {
                    self::assertFalse($app['auth']->guard('web')->check());
                    self::assertNull($read->principal());
                    throw $failure;
                }
            };

            try {
                $service->logout('web');
                self::fail('Expected the post-sign-out observer error.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
            }

            self::assertSame($hooks->actions[2][1], $hooks->actions[3][1]);
            $app['auth']->forgetGuards();
            $app->forgetScopedInstances();
            $response = $app->make(PublishPrincipal::class)->handle(Request::create('/profile'), static function () use ($app): Response {
                self::assertNull($app->make(PrincipalContext::class)->principal());

                return new Response('guest');
            }, 'web');
            self::assertSame('guest', $response->getContent());
        });
    }

    #[Group('sanctum')]
    public function test_failed_bearer_revocation_clears_local_scope_and_does_not_report_sign_out(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            SanctumHost::configure($app);
            SanctumHost::account($app);
            $hooks = new LifecycleHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $read = $app->make(PrincipalContext::class);
            $service = $app->make(TokenAuthenticationService::class);
            $plaintext = $service->login('web', SanctumHost::CREDENTIALS, 'mobile', ['read'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());
            SanctumHost::bearer($app, $plaintext);
            $failure = new RuntimeException('fixture storage failure');
            $app['db']->connection()->beforeExecuting(static function (string $sql) use ($failure): void {
                if (str_starts_with(strtolower($sql), 'delete')) {
                    throw $failure;
                }
            });

            try {
                $service->logout();
                self::fail('Expected failed revocation.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
                $problem = $app->make(ExceptionProblemMapper::class)->map($caught, Request::create('/sign-out'));
                self::assertSame('server.error', $problem->code);
                self::assertStringNotContainsString('fixture storage failure', json_encode($problem, JSON_THROW_ON_ERROR));
            }

            self::assertSame([
                'identity.login.before', 'identity.token.issue.before', 'identity.token.issue.after', 'identity.login.after',
                'identity.logout.before', 'identity.token.revoke.before',
            ], array_column($hooks->actions, 0));
            self::assertNull($read->principal());
            self::assertNotNull(PersonalAccessToken::findToken($plaintext));
        }, SanctumHost::enable(...));
    }
}
