<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use VnrLabs\Beehive\Identity\PrincipalMapper;
use VnrLabs\Beehive\Identity\PrincipalMapping;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\PrincipalClaim;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;

require_once __DIR__.'/IdentityHostTestCase.php';

final class PrincipalMappingTest extends IdentityHostTestCase
{
    public function test_default_mapper_uses_the_verified_local_identifier_without_copying_attributes(): void
    {
        $this->inHost(function (Application $app): void {
            $app['config']->set([
                'app.url' => 'https://host.example.test',
                'auth.guards.local' => ['driver' => 'session', 'provider' => 'local'],
                'auth.providers.local' => ['driver' => 'database', 'table' => 'accounts'],
                'session.driver' => 'array',
                'database.default' => 'sqlite',
                'database.connections.sqlite.database' => ':memory:',
            ]);
            $guard = $app['auth']->guard('local');
            $guard->setUser(new GenericUser(['id' => 42, 'email' => 'same@example.test', 'password' => 'fixture']));
            $principal = $app->make(PrincipalMapping::class)->current('local');

            self::assertSame(['user', '42', 'session', 'https://host.example.test', '42'], [
                $principal->actor->type, $principal->actor->id, $principal->scheme, $principal->issuer, $principal->subject,
            ]);
            self::assertSame([], $principal->claims('email'));
            self::assertSame([], $principal->claims('password'));
            self::assertNull($app->make(PrincipalContext::class)->principal());
        });
    }

    public function test_custom_mapper_is_injected_only_after_trusted_verification_and_preserves_typed_claims(): void
    {
        $this->inHost(function (Application $app): void {
            $app['auth']->viaRequest('external', static fn (Request $request): ?Authenticatable => match ($request->bearerToken()) {
                'verified-one' => new GenericUser(['id' => '42', 'issuer' => 'issuer-one', 'email' => 'same@example.test']),
                'verified-two' => new GenericUser(['id' => '42', 'issuer' => 'issuer-two', 'email' => 'same@example.test']),
                default => null,
            });
            $app['config']->set([
                'auth.guards.external' => ['driver' => 'external', 'principal_mapper' => ExternalFixtureMapper::class],
                'fixture.scheme' => 'trusted-external',
            ]);
            $mapping = $app->make(PrincipalMapping::class);

            self::assertNull($mapping->current('external'));
            self::assertFalse($app->resolved(ExternalFixtureMapper::class));
            $principals = [];
            foreach (['verified-one', 'verified-two'] as $token) {
                $app['auth']->forgetGuards();
                $app->instance('request', Request::create('/protected', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$token]));
                $principals[] = $mapping->current('external');
            }

            [$first, $second] = $principals;
            self::assertSame(['issuer-one', 'issuer-two'], [$first->issuer, $second->issuer]);
            self::assertSame(['issuer-one/42', 'issuer-two/42'], [$first->actor->id, $second->actor->id]);
            self::assertSame('trusted-external', $first->scheme);
            self::assertSame([7, false, null, 0.5], array_map(static fn (PrincipalClaim $claim) => $claim->value, $first->claims('provider.flags')));
            self::assertSame(['issuer-one', 'issuer-one', 'issuer-one', 'issuer-one'], array_map(static fn (PrincipalClaim $claim) => $claim->source, $first->claims('provider.flags')));
            self::assertSame([], $first->claims('email'));
        });
    }
}

final readonly class ExternalFixtureMapper implements PrincipalMapper
{
    public function __construct(private Repository $config) {}

    public function map(Authenticatable $identity, string $guardName): PrincipalUser
    {
        $subject = $identity->getAuthIdentifier();
        $issuer = $identity->issuer;
        $claims = array_map(static fn ($value): PrincipalClaim => new PrincipalClaim('provider.flags', $value, $issuer), [7, false, null, 0.5]);

        return new PrincipalUser(new ActorReference('user', $issuer.'/'.$subject), $this->config->get('fixture.scheme'), $issuer, $subject, $claims);
    }
}
