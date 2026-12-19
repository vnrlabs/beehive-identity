<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Application;
use VnrLabs\Beehive\Identity\PrincipalMapper;
use VnrLabs\Beehive\Identity\PrincipalMapping;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\PrincipalClaim;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;
use VnrLabs\Beehive\PlatformHookContracts\HookArguments;
use VnrLabs\Beehive\PlatformHookContracts\HookContext;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

require_once __DIR__.'/IdentityHostTestCase.php';

final class PrincipalEnrichmentTest extends IdentityHostTestCase
{
    public function test_the_ordinary_filter_keeps_original_values_and_accepts_additive_claims(): void
    {
        $this->inHost(function (Application $app): void {
            [$mapping, $verified, $original, $hooks] = $this->fixture($app);

            self::assertSame($original, $mapping->mapVerified($verified, 'fixture'));
            $hooks->filters = [
                static fn (PrincipalUser $value): PrincipalUser => $value->withEnrichment('people', [new PrincipalClaim('people.staff', true, 'people')]),
                static fn (PrincipalUser $value): PrincipalUser => $value->withEnrichment('billing', [new PrincipalClaim('billing.limit', 5, 'billing')]),
            ];
            $result = $mapping->mapVerified($verified, 'fixture');

            self::assertSame(7, $result->claim('provider.level')->value);
            self::assertSame(5, $result->claim('billing.limit')->value);
            self::assertTrue($result->claim('people.staff')->value);
            self::assertSame([
                ['identity.principal.enrich', $original, null, null],
                ['identity.principal.enrich', $original, null, null],
            ], $hooks->invocations);
        });
    }

    public function test_protected_values_and_claim_provenance_fail_closed(): void
    {
        $this->inHost(function (Application $app): void {
            [$mapping, $verified, $original, $hooks] = $this->fixture($app);
            $originalClaims = $original->claims('provider.level');
            $candidates = [
                null,
                new PrincipalUser(new ActorReference('user', 'other'), 'session', 'host', '42', $originalClaims),
                new PrincipalUser(new ActorReference('service', '42'), 'session', 'host', '42', $originalClaims),
                new PrincipalUser($original->actor, 'other', 'host', '42', $originalClaims),
                new PrincipalUser($original->actor, 'session', 'other', '42', $originalClaims),
                new PrincipalUser($original->actor, 'session', 'host', 'other', $originalClaims),
                new PrincipalUser($original->actor, 'session', 'host', '42'),
                new PrincipalUser($original->actor, 'session', 'host', '42', [new PrincipalClaim('provider.level', '7', 'provider')]),
                new PrincipalUser($original->actor, 'session', 'host', '42', [new PrincipalClaim('provider.level', 7, 'other')]),
                new PrincipalUser($original->actor, 'session', 'host', '42', [...$originalClaims, new PrincipalClaim('bad', 1, 'bad')]),
            ];
            foreach ($candidates as $candidate) {
                $hooks->filters = [static fn () => $candidate];
                try {
                    $mapping->mapVerified($verified, 'fixture');
                    self::fail('Expected protected principal validation.');
                } catch (LogicException $failure) {
                    self::assertSame('identity::errors.invalid_principal_enrichment', $failure->getMessage());
                    self::assertNull($app->make(PrincipalContext::class)->principal());
                }
            }

            $failure = new RuntimeException('fixture handler failure');
            $hooks->filters = [static fn () => throw $failure];
            try {
                $mapping->mapVerified($verified, 'fixture');
                self::fail('Expected original handler failure.');
            } catch (RuntimeException $caught) {
                self::assertSame($failure, $caught);
            }
        });
    }

    private function fixture(Application $app): array
    {
        $verified = new GenericUser(['id' => '42']);
        $original = new PrincipalUser(new ActorReference('user', '42'), 'session', 'host', '42', [new PrincipalClaim('provider.level', 7, 'provider')]);
        $mapper = new class($original) implements PrincipalMapper
        {
            public function __construct(private PrincipalUser $original) {}

            public function map(Authenticatable $identity, string $guardName): PrincipalUser
            {
                return $this->original;
            }
        };
        $app->instance($mapper::class, $mapper);
        $app['config']->set('auth.guards.fixture.principal_mapper', $mapper::class);
        $hooks = new EnrichmentHookFixture;
        $app->instance(HookDispatcher::class, $hooks);

        return [$app->make(PrincipalMapping::class), $verified, $original, $hooks];
    }
}

final class EnrichmentHookFixture implements HookDispatcher
{
    public array $filters = [];

    public array $invocations = [];

    public function doAction(string $name, ?HookArguments $arguments = null, ?HookContext $context = null): void {}

    public function applyFilters(string $name, mixed $value, ?HookArguments $arguments = null, ?HookContext $context = null): mixed
    {
        $this->invocations[] = [$name, $value, $arguments, $context];
        foreach ($this->filters as $filter) {
            $value = $filter($value);
        }

        return $value;
    }
}
