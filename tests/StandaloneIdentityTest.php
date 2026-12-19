<?php

declare(strict_types=1);

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Bus\Dispatcher;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\ApplicationBuilder;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use VnrLabs\Beehive\Identity\Http\Middleware\PublishPrincipal;
use VnrLabs\Beehive\Identity\PrincipalMapper;
use VnrLabs\Beehive\Identity\SessionAuthenticationService;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\PrincipalClaim;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\FoundationProblemRendering;
use VnrLabs\Beehive\PlatformFoundation\Http\Middleware\ScopePrincipal;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';
require_once __DIR__.'/Fixtures/LifecycleHookFixture.php';
require_once __DIR__.'/Fixtures/TrustedSessionProvider.php';

final class StandaloneIdentityTest extends IdentityHostTestCase
{
    public function test_a_clean_host_publishes_verified_typed_claims_and_never_reuses_them_for_guests_or_jobs(): void
    {
        $this->inHost(function (Application $app): void {
            TrustedSessionProvider::configure($app);
            $app['config']->set([
                'auth.guards.trusted.principal_mapper' => StandalonePrincipalMapper::class,
                'queue.connections.sync' => ['driver' => 'sync'],
            ]);
            $hooks = new LifecycleHookFixture;
            $hooks->filter = static fn (PrincipalUser $principal): PrincipalUser => $principal->withEnrichment('people', [
                new PrincipalClaim('people.employee', true, 'people'),
            ]);
            $app->instance(HookDispatcher::class, $hooks);

            $app['router']->get('/fixture/protected', static function (PrincipalContext $context): JsonResponse {
                $principal = $context->principal();

                return new JsonResponse([
                    'actor' => $principal->actor->id,
                    'level' => $principal->claim('fixture.level')->value,
                    'employee' => $principal->claim('people.employee')->value,
                ]);
            })->middleware(['auth:trusted', PublishPrincipal::class.':trusted']);
            $app['router']->get('/fixture/guest', static fn (PrincipalContext $context): JsonResponse => new JsonResponse([
                'actor' => $context->principal()?->actor->id,
            ]))->middleware(PublishPrincipal::class.':trusted');

            $sessions = $app->make(SessionAuthenticationService::class);
            $sessions->login('trusted', TrustedSessionProvider::CREDENTIALS);
            $app['auth']->forgetGuards();
            $protected = $this->request($app, '/fixture/protected');

            self::assertSame(200, $protected->getStatusCode());
            self::assertSame(['actor' => 'fixture:remote-41', 'level' => 7, 'employee' => true], json_decode($protected->getContent(), true, flags: JSON_THROW_ON_ERROR));
            self::assertNull($app->make(PrincipalContext::class)->principal());

            $lifecycle = new QueuePrincipalObservation;
            $app->instance(QueuePrincipalObservation::class, $lifecycle);
            $app->make(Dispatcher::class)->dispatchSync(new ObserveUnrelatedJobPrincipal);
            self::assertSame([null], $lifecycle->observed);

            $sessions->logout('trusted');
            $app['auth']->forgetGuards();
            $guest = $this->request($app, '/fixture/guest');
            self::assertSame(['actor' => null], json_decode($guest->getContent(), true, flags: JSON_THROW_ON_ERROR));
            $denied = $this->request($app, '/fixture/protected');
            self::assertSame(401, $denied->getStatusCode());
            self::assertSame('auth.unauthenticated', json_decode($denied->getContent(), true, flags: JSON_THROW_ON_ERROR)['code']);
            self::assertNull($app->make(PrincipalContext::class)->principal());
        }, configure: static function (ApplicationBuilder $builder): void {
            $builder->withMiddleware(static fn (Middleware $middleware) => $middleware->prepend(ScopePrincipal::class));
            $builder->withExceptions(FoundationProblemRendering::register(...));
        });
    }

    private function request(Application $app, string $path): Response
    {
        $request = Request::create($path, server: [
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_X_ACTOR_ID' => 'untrusted-actor',
        ]);
        $kernel = $app->make(Kernel::class);
        $response = $kernel->handle($request);
        $kernel->terminate($request, $response);

        return $response;
    }
}

final class StandalonePrincipalMapper implements PrincipalMapper
{
    public function map(Authenticatable $identity, string $guardName): PrincipalUser
    {
        $subject = $identity->getAuthIdentifier();

        return new PrincipalUser(new ActorReference('user', 'fixture:'.$subject), 'trusted', 'fixture', $subject, [
            new PrincipalClaim('fixture.level', 7, 'fixture'),
        ]);
    }
}

final class QueuePrincipalObservation
{
    public array $observed = [];
}

final class ObserveUnrelatedJobPrincipal implements ShouldQueue
{
    use Queueable;

    public function handle(PrincipalContext $context, QueuePrincipalObservation $observation): void
    {
        $observation->observed[] = $context->principal();
    }
}
