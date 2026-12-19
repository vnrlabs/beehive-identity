<?php

declare(strict_types=1);

use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\GenericUser;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use VnrLabs\Beehive\Identity\Http\Middleware\PublishPrincipal;
use VnrLabs\Beehive\Identity\PrincipalMapper;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;
use VnrLabs\Beehive\PlatformFoundation\Context\PrincipalScope;
use VnrLabs\Beehive\PlatformFoundation\Http\Middleware\ScopePrincipal;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/PrincipalEnrichmentTest.php';

final class PublishPrincipalTest extends IdentityHostTestCase
{
    public function test_a_verified_request_exposes_only_its_final_scoped_principal(): void
    {
        $this->inHost(function (Application $app): void {
            $verified = new GenericUser(['id' => 'verified-subject']);
            $app['auth']->viaRequest('fixture', static fn (Request $request): ?Authenticatable => $request->bearerToken() === 'permitted' ? $verified : null);
            $app['config']->set('auth.guards.external', ['driver' => 'fixture', 'principal_mapper' => RequestFixtureMapper::class]);
            $mapper = new RequestFixtureMapper;
            $app->instance(RequestFixtureMapper::class, $mapper);
            $hook = new EnrichmentHookFixture;
            $app->instance(HookDispatcher::class, $hook);
            $read = $app->make(PrincipalContext::class);
            $published = [];
            $handler = function () use ($app, $read, $verified, &$published): Response {
                self::assertSame($verified, $app['auth']->user());
                $published[] = $read->principal();

                return new Response('protected');
            };

            for ($requestNumber = 0; $requestNumber < 2; $requestNumber++) {
                $request = $this->request($app, 'permitted');
                self::assertSame('protected', $this->protectedRequest($app, $request, $handler)->getContent());
                self::assertNull($read->principal());
            }
            self::assertSame(['verified-subject', 'verified-subject'], array_column($published, 'subject'));
            self::assertNotSame($published[0], $published[1]);
            self::assertSame(2, $mapper->maps);
            self::assertCount(2, $hook->invocations);

            $guest = $this->request($app, 'denied');
            $response = $app->make(PublishPrincipal::class)->handle($guest, function () use ($read): Response {
                self::assertNull($read->principal());

                return new Response('guest');
            }, 'external');
            self::assertSame('guest', $response->getContent());
            $app->forgetScopedInstances();
            self::assertNull($app->make(PrincipalContext::class)->principal());
        });
    }

    public function test_denial_invalid_enrichment_and_handler_exceptions_cannot_leak_a_principal(): void
    {
        $this->inHost(function (Application $app): void {
            $app['auth']->viaRequest('fixture', static fn (Request $request): ?Authenticatable => $request->bearerToken() === 'permitted' ? new GenericUser(['id' => 'verified-subject']) : null);
            $app['config']->set('auth.guards.external', ['driver' => 'fixture', 'principal_mapper' => RequestFixtureMapper::class]);
            $scope = $app->make(PrincipalScope::class);
            $read = $app->make(PrincipalContext::class);
            $scope->publish(new PrincipalUser(new ActorReference('user', 'stale'), 'fixture', 'host', 'stale'));
            $never = static fn () => throw new UnexpectedValueException('Protected handler ran.');

            $denied = $this->request($app, 'denied');
            try {
                $this->protectedRequest($app, $denied, $never);
                self::fail('Expected native authentication failure.');
            } catch (AuthenticationException) {
                self::assertNull($read->principal());
            }

            $hooks = new EnrichmentHookFixture;
            $app->instance(HookDispatcher::class, $hooks);
            $hooks->filters = [static fn () => null];
            $permitted = $this->request($app, 'permitted');
            try {
                $this->protectedRequest($app, $permitted, $never);
                self::fail('Expected enrichment failure.');
            } catch (LogicException $failure) {
                self::assertSame('identity::errors.invalid_principal_enrichment', $failure->getMessage());
                self::assertNull($read->principal());
            }

            $hooks->filters = [];
            $failure = new RuntimeException('protected failure');
            try {
                $this->protectedRequest($app, $permitted, static function () use ($read, $failure): never {
                    self::assertSame('verified-subject', $read->principal()->subject);
                    throw $failure;
                });
                self::fail('Expected protected failure.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
                self::assertNull($read->principal());
            }
        });
    }

    private function request(Application $app, string $credential): Request
    {
        $app['auth']->forgetGuards();
        $app->instance('request', $request = Request::create('/protected', server: [
            'HTTP_AUTHORIZATION' => 'Bearer '.$credential,
            'HTTP_ACCEPT' => 'application/json',
        ]));

        return $request;
    }

    private function protectedRequest(Application $app, Request $request, Closure $handler): Response
    {
        return $app->make(ScopePrincipal::class)->handle($request, fn (Request $request): Response => $app->make(Authenticate::class)->handle(
            $request,
            fn (Request $request): Response => $app->make(PublishPrincipal::class)->handle($request, $handler, 'external'),
            'external',
        ));
    }
}

final class RequestFixtureMapper implements PrincipalMapper
{
    public int $maps = 0;

    public function map(Authenticatable $identity, string $guardName): PrincipalUser
    {
        $this->maps++;
        $subject = $identity->getAuthIdentifier();

        return new PrincipalUser(new ActorReference('user', $subject), 'trusted', 'fixture', $subject);
    }
}
