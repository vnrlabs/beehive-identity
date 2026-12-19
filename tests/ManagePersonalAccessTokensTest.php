<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Access\Response as AuthorizationResponse;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Date;
use Laravel\Sanctum\PersonalAccessToken;
use PHPUnit\Framework\Attributes\Group;
use VnrLabs\Beehive\Identity\SessionAuthenticationService;
use VnrLabs\Beehive\Identity\TokenAuthenticationService;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/Fixtures/LifecycleHookFixture.php';

#[Group('sanctum')]
final class ManagePersonalAccessTokensTest extends IdentityHostTestCase
{
    public function test_a_signed_in_owner_manages_tokens_without_ending_the_web_session(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            SanctumHost::configure($app);
            $owner = SanctumHost::account($app);
            $foreign = SanctumHost::account($app, 22)->createToken('foreign');
            $hooks = new LifecycleHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $principal = $app->make(SessionAuthenticationService::class)->login('web', SanctumHost::CREDENTIALS);
            $sessionId = $app['session.store']->getId();
            $tokens = $app->make(TokenAuthenticationService::class);
            $expectedExpiry = Date::now()->addHour()->startOfSecond();
            $authorizeIssue = static fn ($user, $name, $abilities, $expiresAt): AuthorizationResponse => ($user->is($owner) && $abilities === ['read'] && $expiresAt === $expectedExpiry) ? AuthorizationResponse::allow() : AuthorizationResponse::deny();
            $authorizeManagement = static fn ($user): AuthorizationResponse => ($user->is($owner) ? AuthorizationResponse::allow() : AuthorizationResponse::deny());

            try {
                $tokens->issue('denied', ['write'], $authorizeIssue, $expectedExpiry);
                self::fail('Expected host authorization to deny the requested ability.');
            } catch (AuthorizationException) {
                self::assertSame([], $tokens->listTokens($authorizeManagement));
            }

            $first = $tokens->issue('first', ['read'], $authorizeIssue, $expectedExpiry);
            $second = $tokens->issue('second', ['read'], $authorizeIssue, $expectedExpiry);
            $listed = $tokens->listTokens($authorizeManagement);
            self::assertSame(['first', 'second'], array_column($listed, 'name'));
            self::assertSame([['read'], ['read']], array_column($listed, 'abilities'));
            self::assertSame([$expectedExpiry->toISOString(), $expectedExpiry->toISOString()], array_column($listed, 'expiresAt'));
            self::assertArrayNotHasKey('token', $listed[0]);
            self::assertStringNotContainsString($first, json_encode($listed, JSON_THROW_ON_ERROR));

            try {
                $tokens->revoke($foreign->accessToken->getKey(), $authorizeManagement);
                self::fail('Expected the foreign token to be unreachable.');
            } catch (AuthorizationException) {
                self::assertNotNull(PersonalAccessToken::findToken($foreign->plainTextToken));
            }

            $tokens->revoke($listed[0]['id'], $authorizeManagement);
            self::assertNull(PersonalAccessToken::findToken($first));
            self::assertNotNull(PersonalAccessToken::findToken($second));
            self::assertSame(1, $tokens->revokeAll($authorizeManagement));
            self::assertSame([], $tokens->listTokens($authorizeManagement));
            self::assertNull(PersonalAccessToken::findToken($second));
            self::assertNotNull(PersonalAccessToken::findToken($foreign->plainTextToken));
            self::assertSame($sessionId, $app['session.store']->getId());
            self::assertSame(21, $app['auth']->guard('web')->id());
            self::assertSame($principal, $app->make(PrincipalContext::class)->principal());
            self::assertSame([
                'identity.login.before', 'identity.login.after',
                'identity.token.issue.before', 'identity.token.issue.after',
                'identity.token.issue.before', 'identity.token.issue.after',
                'identity.token.revoke.before', 'identity.token.revoke.after',
                'identity.token.revoke.before', 'identity.token.revoke.after',
            ], array_column($hooks->actions, 0));
        }, SanctumHost::enable(...));
    }
}
