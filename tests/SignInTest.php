<?php

declare(strict_types=1);

use Illuminate\Auth\Access\Response as AuthorizationResponse;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Laravel\Sanctum\TransientToken;
use PHPUnit\Framework\Attributes\Group;
use VnrLabs\Beehive\Identity\ConfiguredAuthentication;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\Identity\SessionAuthenticationService;
use VnrLabs\Beehive\Identity\TokenAuthenticationService;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ExceptionProblemMapper;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/Fixtures/LifecycleHookFixture.php';
require_once __DIR__.'/Fixtures/TrustedSessionProvider.php';

final class SignInTest extends IdentityHostTestCase
{
    public function test_a_trusted_identity_signs_in_and_resumes_the_session_without_a_local_account(): void
    {
        $this->inHost(function (Application $app): void {
            TrustedSessionProvider::configure($app);
            $hooks = new LifecycleHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $read = $app->make(PrincipalContext::class);

            $principal = $app->make(SessionAuthenticationService::class)->login('trusted', TrustedSessionProvider::CREDENTIALS);

            self::assertSame($principal, $read->principal());
            self::assertSame(['urn:fixture:trusted-provider', 'remote-41'], [$principal->issuer, $principal->subject]);
            self::assertSame([
                ['identity.login.before', ['guardName' => 'trusted'], null],
                ['identity.login.after', ['guardName' => 'trusted', 'principal' => $principal], null],
            ], $hooks->actions);
            $app['auth']->forgetGuards();
            self::assertSame('remote-41', $app->make(ConfiguredAuthentication::class)->current('trusted')->getAuthIdentifier());
        });
    }

    public function test_invalid_proof_and_provider_denial_produce_the_same_sign_in_failure(): void
    {
        $this->inHost(function (Application $app): void {
            $provider = TrustedSessionProvider::configure($app);
            $hooks = new LifecycleHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $service = $app->make(SessionAuthenticationService::class);
            $read = $app->make(PrincipalContext::class);
            $mapper = $app->make(ExceptionProblemMapper::class);
            $failures = [];

            foreach ([true, false] as $providerAllowsLogin) {
                $provider->allowsLogin = $providerAllowsLogin;
                $credentials = $providerAllowsLogin
                    ? array_replace(TrustedSessionProvider::CREDENTIALS, ['proof' => 'wrong'])
                    : TrustedSessionProvider::CREDENTIALS;
                try {
                    $service->login('trusted', $credentials);
                    self::fail('Expected trusted provider rejection.');
                } catch (AuthenticationRejected $failure) {
                    $failures[] = $mapper->map($failure, Request::create('/sign-in'))->jsonSerialize();
                }
                self::assertFalse($app['auth']->guard('trusted')->check());
                self::assertNull($read->principal());
            }

            self::assertSame($failures[0], $failures[1]);
            self::assertSame(401, $failures[0]['status']);
            self::assertSame([
                ['identity.login.before', ['guardName' => 'trusted'], null],
                ['identity.login.failed', ['guardName' => 'trusted', 'failureCode' => 'identity.authentication_rejected'], null],
                ['identity.login.before', ['guardName' => 'trusted'], null],
                ['identity.login.failed', ['guardName' => 'trusted', 'failureCode' => 'identity.authentication_rejected'], null],
            ], $hooks->actions);
        });
    }

    #[Group('sanctum')]
    public function test_stateful_and_bearer_sign_in_share_the_verified_principal_api(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';
        $this->inHost(function (Application $app): void {
            SanctumHost::configure($app);
            SanctumHost::account($app);
            $sessions = $app->make(SessionAuthenticationService::class);
            $tokenService = $app->make(TokenAuthenticationService::class);
            $auth = $app->make(ConfiguredAuthentication::class);
            $read = $app->make(PrincipalContext::class);

            $session = $sessions->login('web', SanctumHost::CREDENTIALS);
            self::assertInstanceOf(TransientToken::class, $auth->current('sanctum')->currentAccessToken());
            $sessions->logout('web');
            $plaintext = $tokenService->login('web', SanctumHost::CREDENTIALS, 'mobile', ['read'], static fn (): AuthorizationResponse => AuthorizationResponse::allow());
            $bearer = $read->principal();

            self::assertSame([$session->actor->id, $session->subject, $session->issuer], [$bearer->actor->id, $bearer->subject, $bearer->issuer]);
            SanctumHost::bearer($app, $plaintext);
            self::assertSame(21, $auth->current('sanctum')->getAuthIdentifier());
            self::assertFalse($app['auth']->guard('web')->check());
        }, SanctumHost::enable(...));
    }
}
