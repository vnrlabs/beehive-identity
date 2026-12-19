<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Access\Response as AuthorizationResponse;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Date;
use Laravel\Sanctum\PersonalAccessToken;
use PHPUnit\Framework\Attributes\Group;
use VnrLabs\Beehive\Identity\ConfiguredAuthentication;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\Identity\TokenAuthenticationService;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformFoundation\Context\PrincipalScope;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ProblemMappingRegistry;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/Fixtures/LifecycleHookFixture.php';

#[Group('sanctum')]
final class TokenAuthenticationServiceTest extends IdentityHostTestCase
{
    public function test_optional_token_login_uses_authorized_native_issuance_before_the_success_action(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            [$service, $owner, $hooks, $read] = $this->fixture($app);
            $checks = [];
            $hooks->observe = static function (string $name) use ($owner, $read, &$checks): void {
                $checks[] = [$name, $owner->tokens()->count(), $read->principal()?->subject];
            };
            $expires = Date::now()->addDay()->startOfSecond();
            $plaintext = $service->login('web', SanctumHost::CREDENTIALS, 'mobile', ['read'], static fn ($user, $name, $abilities, $expiry): AuthorizationResponse => ($user->getKey() === 21 && $name === 'mobile' && $abilities === ['read'] && $expiry === $expires) ? AuthorizationResponse::allow() : AuthorizationResponse::deny(), $expires);
            $stored = $owner->tokens()->sole();

            self::assertSame([
                ['identity.login.before', 0, null],
                ['identity.token.issue.before', 0, null],
                ['identity.token.issue.after', 1, null],
                ['identity.login.after', 1, '21'],
            ], $checks);
            self::assertSame([
                ['identity.login.before', ['guardName' => 'sanctum'], null],
                ['identity.token.issue.before', ['guardName' => 'sanctum'], null],
                ['identity.token.issue.after', ['guardName' => 'sanctum', 'tokenId' => $stored->getKey()], null],
                ['identity.login.after', ['guardName' => 'sanctum', 'principal' => $read->principal()], null],
            ], $hooks->actions);
            self::assertTrue($stored->can('read'));
            self::assertFalse($stored->can('write'));
            self::assertSame($expires->toISOString(), $stored->expires_at->toISOString());
            self::assertSame($stored->getKey(), PersonalAccessToken::findToken($plaintext)->getKey());
            self::assertStringNotContainsString($plaintext, serialize($hooks->actions));
            self::assertFalse($app['auth']->guard('web')->check());
        }, SanctumHost::enable(...));
    }

    public function test_rejection_enrichment_and_failed_writes_leave_no_owned_token_or_success(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            [$service, $owner, $hooks, $read] = $this->fixture($app);
            try {
                $service->login('web', array_replace(SanctumHost::CREDENTIALS, ['password' => 'wrong']), 'mobile', ['read'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());
                self::fail('Expected credential rejection.');
            } catch (AuthenticationRejected) {
                self::assertSame(['identity.login.before', 'identity.login.failed'], array_column($hooks->actions, 0));
            }

            $hooks->actions = [];
            $hooks->filter = static fn () => null;
            try {
                $service->login('web', SanctumHost::CREDENTIALS, 'mobile', ['read'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());
                self::fail('Expected required principal validation.');
            } catch (LogicException $failure) {
                self::assertSame('identity::errors.invalid_principal_enrichment', $failure->getMessage());
            }
            self::assertSame(['identity.login.before'], array_column($hooks->actions, 0));

            $hooks->actions = [];
            $hooks->filter = null;
            $failure = new RuntimeException('fixture write observer');
            $app['events']->listen('eloquent.created: '.PersonalAccessToken::class, static fn () => throw $failure);
            try {
                $service->login('web', SanctumHost::CREDENTIALS, 'mobile', ['read'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());
                self::fail('Expected the failed native token write.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
            }
            self::assertSame(['identity.login.before', 'identity.token.issue.before'], array_column($hooks->actions, 0));
            self::assertSame(0, $owner->tokens()->count());
            self::assertNull($read->principal());
        }, SanctumHost::enable(...));
    }

    public function test_owned_token_management_applies_policy_and_never_returns_stored_secrets(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            [$service, $owner, $hooks] = $this->fixture($app);
            $foreign = SanctumHost::account($app, 22)->createToken('foreign');
            $current = $owner->createToken('current');
            SanctumHost::bearer($app, $current->plainTextToken);
            $deny = static fn (): AuthorizationResponse => AuthorizationResponse::deny(code: 'fixture.token.held');
            $app->make(ProblemMappingRegistry::class)
                ->registerRestriction('fixture.token.held', 'fixture::errors.held');
            foreach ([
                fn () => $service->login('web', SanctumHost::CREDENTIALS, 'denied', ['read'], $deny),
                fn () => $service->issue('denied', ['read'], $deny),
                fn () => $service->listTokens($deny),
                fn () => $service->revoke($current->accessToken->getKey(), $deny),
                fn () => $service->revokeAll($deny),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('Expected structured host denial.');
                } catch (AuthorizationException $failure) {
                    self::assertSame('fixture.token.held', $failure->response()->code());
                    self::assertSame(1, $owner->tokens()->count());
                }
            }
            self::assertSame(['identity.login.before', 'identity.login.failed'], array_column($hooks->actions, 0));
            $hooks->actions = [];
            $allowsRead = static fn ($user, $name, $abilities): AuthorizationResponse => ($user->getKey() === 21 && $abilities === ['read']) ? AuthorizationResponse::allow() : AuthorizationResponse::deny();

            try {
                $service->issue('invalid', ['write'], $allowsRead);
                self::fail('Expected ability denial.');
            } catch (AuthorizationException $failure) {
                self::assertSame('identity::errors.token_operation_denied', $failure->getMessage());
            }
            self::assertSame([], $hooks->actions);
            $new = $service->issue('extra', ['read'], $allowsRead);
            $tokens = $service->listTokens(static fn (): AuthorizationResponse => AuthorizationResponse::allow());
            self::assertSame(['current', 'extra'], array_column($tokens, 'name'));
            self::assertSame(['id', 'name', 'abilities', 'createdAt', 'lastUsedAt', 'expiresAt'], array_keys($tokens[1]));
            self::assertStringNotContainsString($new, json_encode($tokens, JSON_THROW_ON_ERROR));

            try {
                $service->revoke($foreign->accessToken->getKey(), static fn (): AuthorizationResponse => AuthorizationResponse::allow());
                self::fail('Expected foreign ownership denial.');
            } catch (AuthorizationException) {
                self::assertNotNull(PersonalAccessToken::findToken($foreign->plainTextToken));
            }
            $service->revoke($tokens[1]['id'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());
            self::assertNull(PersonalAccessToken::findToken($new));
            self::assertSame(1, $service->revokeAll(static fn (): AuthorizationResponse => AuthorizationResponse::allow()));
            self::assertSame(0, $owner->tokens()->count());
            $guard = ['guardName' => 'sanctum'];
            $specific = $guard + ['scope' => 'specific', 'tokenId' => $tokens[1]['id']];
            $all = $guard + ['scope' => 'all', 'tokenId' => null];
            self::assertSame([
                ['identity.token.issue.before', $guard, null],
                ['identity.token.issue.after', $guard + ['tokenId' => $tokens[1]['id']], null],
                ['identity.token.revoke.before', $specific, null],
                ['identity.token.revoke.after', $specific + ['revokedCount' => 1], null],
                ['identity.token.revoke.before', $all, null],
                ['identity.token.revoke.after', $all + ['revokedCount' => 1], null],
            ], $hooks->actions);
            self::assertNull(PersonalAccessToken::findToken($current->plainTextToken));
        }, SanctumHost::enable(...));
    }

    public function test_logout_revokes_only_the_current_bearer_and_rejects_a_stateful_token(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            [$service, $owner, $hooks, $read] = $this->fixture($app);
            $app['session.store']->put($app['auth']->guard('web')->getName(), 21);
            try {
                $service->logout();
                self::fail('Expected rejection of stateful Sanctum logout.');
            } catch (LogicException $failure) {
                self::assertSame('identity::errors.persistent_token_required', $failure->getMessage());
                self::assertTrue($app['auth']->guard('web')->check());
            }
            self::assertSame([], $hooks->actions);

            $app['session.store']->flush();
            $survivor = $owner->createToken('other');
            $current = $owner->createToken('current');
            SanctumHost::bearer($app, $current->plainTextToken);
            $observed = [];
            $hooks->observe = static function (string $name) use ($owner, $current, &$observed): void {
                $observed[] = [$name, $owner->tokens()->whereKey($current->accessToken->getKey())->exists()];
            };
            $service->logout();

            $args = ['guardName' => 'sanctum', 'scope' => 'current', 'tokenId' => $current->accessToken->getKey()];
            self::assertSame([
                ['identity.logout.before', true], ['identity.token.revoke.before', true],
                ['identity.token.revoke.after', false], ['identity.logout.after', false],
            ], $observed);
            self::assertSame(['identity.token.revoke.before', $args, null], $hooks->actions[1]);
            self::assertSame(['identity.token.revoke.after', $args + ['revokedCount' => 1], null], $hooks->actions[2]);
            self::assertSame($hooks->actions[0][1], $hooks->actions[3][1]);
            self::assertSame('21', $hooks->actions[3][1]['principal']->subject);
            self::assertNull($read->principal());
            self::assertNull(PersonalAccessToken::findToken($current->plainTextToken));
            self::assertNotNull(PersonalAccessToken::findToken($survivor->plainTextToken));
            self::assertNull($app->make(ConfiguredAuthentication::class)->current('sanctum'));
        }, SanctumHost::enable(...));
    }

    public function test_token_observer_failures_do_not_report_false_success_or_leave_revoked_authentication(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            [$service, $owner, $hooks, $read] = $this->fixture($app);
            $failure = new RuntimeException('fixture token observer');
            $failOn = 'identity.token.issue.before';
            $hooks->observe = static function (string $name) use ($failure, &$failOn): void {
                if ($name === $failOn) {
                    throw $failure;
                }
            };
            $login = fn () => $service->login('web', SanctumHost::CREDENTIALS, 'mobile', ['read'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());

            $this->assertObserverFailure($failure, $login);
            self::assertSame(0, $owner->tokens()->count());
            self::assertSame(['identity.login.before', $failOn], array_column($hooks->actions, 0));

            $failOn = 'identity.token.issue.after';
            $hooks->actions = [];
            $this->assertObserverFailure($failure, $login);
            self::assertSame(1, $owner->tokens()->count());
            self::assertNull($read->principal());
            self::assertSame(['identity.login.before', 'identity.token.issue.before', $failOn], array_column($hooks->actions, 0));

            $failOn = '';
            $plaintext = $login();
            $principal = $read->principal();
            SanctumHost::bearer($app, $plaintext);
            $auth = $app->make(ConfiguredAuthentication::class);
            self::assertNotNull($auth->current('sanctum'));

            $failOn = 'identity.token.revoke.before';
            $hooks->actions = [];
            $this->assertObserverFailure($failure, $service->logout(...));
            self::assertNotNull(PersonalAccessToken::findToken($plaintext));
            self::assertSame(['identity.logout.before', $failOn], array_column($hooks->actions, 0));

            $app->make(PrincipalScope::class)->publish($principal);
            $failOn = 'identity.token.revoke.after';
            $hooks->actions = [];
            $this->assertObserverFailure($failure, $service->logout(...));
            self::assertNull(PersonalAccessToken::findToken($plaintext));
            self::assertNull($auth->current('sanctum'));
            self::assertNull($read->principal());
            self::assertSame(['identity.logout.before', 'identity.token.revoke.before', $failOn], array_column($hooks->actions, 0));
        }, SanctumHost::enable(...));
    }

    public function test_zero_owned_revocation_reports_zero_and_unbound_dispatcher_keeps_operations_usable(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            [$service, $owner, $hooks] = $this->fixture($app);
            $app['session.store']->put($app['auth']->guard('web')->getName(), 21);
            $allows = static fn (): AuthorizationResponse => AuthorizationResponse::allow();

            self::assertSame(0, $service->revokeAll($allows));
            $args = ['guardName' => 'sanctum', 'scope' => 'all', 'tokenId' => null];
            self::assertSame([
                ['identity.token.revoke.before', $args, null],
                ['identity.token.revoke.after', $args + ['revokedCount' => 0], null],
            ], $hooks->actions);

            $app->forgetInstance(HookDispatcher::class);
            $app->forgetScopedInstances();
            $unbound = $app->make(TokenAuthenticationService::class);
            $plaintext = $unbound->issue('fixture', ['read'], $allows);
            self::assertSame(1, $owner->tokens()->count());
            $unbound->revoke(PersonalAccessToken::findToken($plaintext)->getKey(), $allows);
            self::assertSame(0, $owner->tokens()->count());
            self::assertCount(2, $hooks->actions);
        }, SanctumHost::enable(...));
    }

    private function assertObserverFailure(RuntimeException $failure, Closure $operation): void
    {
        try {
            $operation();
            self::fail('Expected the original observer exception.');
        } catch (RuntimeException $caught) {
            self::assertSame($failure, $caught);
        }
    }

    private function fixture(Application $app): array
    {
        SanctumHost::configure($app);
        $owner = SanctumHost::account($app);
        $hooks = new LifecycleHookFixture;
        $app->instance(HookDispatcher::class, $hooks);

        return [$app->make(TokenAuthenticationService::class), $owner, $hooks, $app->make(PrincipalContext::class)];
    }
}
