<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ExceptionProblemMapper;

require_once __DIR__.'/IdentityHostTestCase.php';

final class AuthenticationRejectedTest extends IdentityHostTestCase
{
    public function test_provider_denial_is_localized_and_indistinguishable_from_invalid_credentials(): void
    {
        $this->inHost(function (Application $app): void {
            $verified = new GenericUser(['id' => 'verified']);
            $app['auth']->viaRequest('fixture', static fn (Request $request): ?Authenticatable => match ($request->bearerToken()) {
                'fixture-allowed' => $verified,
                default => null,
            });
            $app['config']->set('auth.guards.fixture', ['driver' => 'fixture']);
            $problems = [];
            foreach (['fixture-allowed', 'fixture-ineligible', 'fixture-invalid'] as $credential) {
                $request = Request::create('/api/sign-in', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$credential]);
                $app->instance('request', $request);
                $app['auth']->forgetGuards();
                try {
                    $result = $app['auth']->guard('fixture')->user() ?? throw new AuthenticationRejected;
                    self::assertSame($verified, $result);
                } catch (AuthenticationRejected $failure) {
                    self::assertSame('identity::errors.authentication_rejected', $failure->getMessage());
                    self::assertNull($app->make(PrincipalContext::class)->principal());
                    $problems[] = $app->make(ExceptionProblemMapper::class)->map($failure, $request)->jsonSerialize();
                }
            }

            self::assertCount(2, $problems);
            self::assertSame($problems[0], $problems[1]);
            self::assertSame(401, $problems[0]['status']);
            self::assertSame('identity.authentication_rejected', $problems[0]['code']);
            self::assertSame('Sign-in failed.', $problems[0]['title']);
            self::assertArrayNotHasKey('detail', $problems[0]);
            self::assertStringNotContainsString('fixture-', json_encode($problems, JSON_THROW_ON_ERROR));
        });
    }
}
