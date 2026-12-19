<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Access\Response as AuthorizationResponse;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Foundation\Application;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\Identity\SessionAuthenticationService;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ProblemMappingRegistry;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/Fixtures/LifecycleHookFixture.php';
require_once __DIR__.'/Fixtures/SessionHost.php';

final class SessionAuthenticationServiceTest extends IdentityHostTestCase
{
    public function test_native_session_lifecycle_orders_authenticated_state_hooks_and_native_events(): void
    {
        $this->inHost(function (Application $app): void {
            [$service, $hooks, $read] = $this->fixture($app);
            $session = $app['session.store'];
            $guard = $app['auth']->guard('web');
            $timeline = [];
            $hooks->observe = static function (string $name) use (&$timeline, $read, $guard): void {
                $timeline[] = [$name, $guard->check(), $read->principal()?->subject];
            };
            $app['events']->listen(Login::class, static function () use (&$timeline): void {
                $timeline[] = 'native login';
            });
            $app['events']->listen(Logout::class, static function () use (&$timeline): void {
                $timeline[] = 'native logout';
            });
            $initialId = $session->getId();

            $principal = $service->login('web', SessionHost::CREDENTIALS);

            self::assertSame($principal, $read->principal());
            self::assertNotSame($initialId, $session->getId());
            self::assertSame(41, $session->get($guard->getName()));
            $signedInToken = $session->token();
            $signedInId = $session->getId();
            $service->logout('web');

            self::assertSame([
                ['identity.login.before', false, null],
                'native login',
                ['identity.login.after', true, '41'],
                ['identity.logout.before', true, '41'],
                'native logout',
                ['identity.logout.after', false, null],
            ], $timeline);
            self::assertNotSame($signedInId, $session->getId());
            self::assertNotSame($signedInToken, $session->token());
            self::assertNull($read->principal());
            self::assertFalse($session->has($guard->getName()));
            self::assertSame(['identity.login.before', ['guardName' => 'web'], null], $hooks->actions[0]);
            self::assertSame(['identity.login.after', ['guardName' => 'web', 'principal' => $principal], null], $hooks->actions[1]);
            self::assertSame(['guardName', 'principal'], array_keys($hooks->actions[2][1]));
            self::assertSame($hooks->actions[2][1], $hooks->actions[3][1]);
            self::assertSame('41', $hooks->actions[3][1]['principal']->subject);

            self::assertTrue($guard->attempt(SessionHost::CREDENTIALS));
            $guard->logout();
            self::assertCount(4, $hooks->actions);
        });
    }

    public function test_provider_denial_and_required_enrichment_fail_before_establishment(): void
    {
        $this->inHost(function (Application $app): void {
            [$service, $hooks, $read] = $this->fixture($app);
            $session = $app['session.store'];
            $guard = $app['auth']->guard('web');
            $id = $session->getId();

            try {
                $service->login('web', SessionHost::CREDENTIALS, shouldAuthenticate: static fn (): AuthorizationResponse => AuthorizationResponse::deny());
                self::fail('Expected host eligibility denial.');
            } catch (AuthenticationRejected) {
                self::assertSame([
                    ['identity.login.before', ['guardName' => 'web'], null],
                    ['identity.login.failed', ['guardName' => 'web', 'failureCode' => 'identity.authentication_rejected'], null],
                ], $hooks->actions);
            }

            $hooks->actions = [];
            $hooks->filter = static fn () => null;
            try {
                $service->login('web', SessionHost::CREDENTIALS);
                self::fail('Expected invalid enrichment.');
            } catch (LogicException $failure) {
                self::assertSame('identity::errors.invalid_principal_enrichment', $failure->getMessage());
                self::assertSame(['identity.login.before'], array_column($hooks->actions, 0));
            }
            self::assertSame($id, $session->getId());
            self::assertFalse($guard->check());
            self::assertNull($read->principal());
        });
    }

    public function test_verified_denials_preserve_registered_reasons_and_invalid_results_fail_closed(): void
    {
        $this->inHost(function (Application $app): void {
            [$service, , $read] = $this->fixture($app);
            $app->make(ProblemMappingRegistry::class)
                ->registerRestriction('fixture.login.held', 'fixture::errors.held');
            $policy = static fn (): AuthorizationResponse => AuthorizationResponse::deny(code: 'fixture.login.held');
            try {
                $service->login('web', SessionHost::CREDENTIALS, shouldAuthenticate: $policy);
                self::fail('Expected verification policy denial.');
            } catch (AuthorizationException $denial) {
                self::assertSame('fixture.login.held', $denial->response()->code());
            }
            try {
                $service->login('web', array_replace(SessionHost::CREDENTIALS, ['password' => 'incorrect']), shouldAuthenticate: $policy);
                self::fail('Expected credential rejection.');
            } catch (AuthenticationRejected) {
                self::assertFalse($app['auth']->guard('web')->check());
            }
            foreach ([null, false, true] as $invalid) {
                try {
                    $service->login('web', SessionHost::CREDENTIALS, shouldAuthenticate: static fn () => $invalid);
                    self::fail('Expected invalid decision rejection.');
                } catch (LogicException $failure) {
                    self::assertSame('identity::errors.invalid_authentication_decision', $failure->getMessage());
                    self::assertNull($read->principal());
                    self::assertFalse($app['auth']->guard('web')->check());
                }
            }
        });
    }

    public function test_a_native_establishment_failure_cleans_up_a_partially_written_session(): void
    {
        $this->inHost(function (Application $app): void {
            [$service, $hooks, $read] = $this->fixture($app);
            $failure = new RuntimeException('fixture native listener');
            $app['events']->listen(Login::class, static fn () => throw $failure);

            try {
                $service->login('web', SessionHost::CREDENTIALS);
                self::fail('Expected native establishment failure.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
            }

            $guard = $app['auth']->guard('web');
            self::assertFalse($app['session.store']->has($guard->getName()));
            self::assertFalse($guard->check());
            self::assertNull($read->principal());
            self::assertSame(['identity.login.before'], array_column($hooks->actions, 0));
        });
    }

    public function test_a_post_success_observer_failure_does_not_roll_back_or_emit_rejection(): void
    {
        $this->inHost(function (Application $app): void {
            [$service, $hooks, $read] = $this->fixture($app);
            $failure = new RuntimeException('fixture success observer');
            $hooks->observe = static function (string $name) use ($failure): void {
                if ($name === 'identity.login.after') {
                    throw $failure;
                }
            };

            try {
                $service->login('web', SessionHost::CREDENTIALS);
                self::fail('Expected post-success observer failure.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
            }
            self::assertTrue($app['auth']->guard('web')->check());
            self::assertSame('41', $read->principal()->subject);
            self::assertSame(['identity.login.before', 'identity.login.after'], array_column($hooks->actions, 0));
        });
    }

    private function fixture(Application $app): array
    {
        SessionHost::configure($app);
        $hooks = new LifecycleHookFixture;
        $app->instance(HookDispatcher::class, $hooks);

        return [$app->make(SessionAuthenticationService::class), $hooks, $app->make(PrincipalContext::class)];
    }
}
