<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use LogicException;
use ReflectionProperty;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

/** @internal */
final readonly class PrincipalMapping
{
    public function __construct(
        private ConfiguredAuthentication $authentication,
        private Repository $config,
        private Container $container,
        private ?HookDispatcher $hooks = null,
    ) {}

    public function current(string $guardName): ?PrincipalUser
    {
        $verified = $this->authentication->current($guardName);

        return $verified === null ? null : $this->mapVerified($verified, $guardName);
    }

    public function mapVerified(Authenticatable $verified, string $guardName): PrincipalUser
    {
        $mapperClass = $this->config->get("auth.guards.{$guardName}.principal_mapper", LaravelPrincipalMapper::class);
        if (! is_string($mapperClass) || ! is_a($mapperClass, PrincipalMapper::class, true)) {
            throw new LogicException('identity::errors.invalid_principal_mapping');
        }

        $original = $this->container->make($mapperClass)->map($verified, $guardName);
        if ($this->hooks === null) {
            return $original;
        }

        $enriched = $this->hooks->applyFilters('identity.principal.enrich', $original);
        if ($enriched === $original) {
            return $original;
        }

        if (! $enriched instanceof PrincipalUser
            || $enriched->actor->type !== $original->actor->type
            || $enriched->actor->id !== $original->actor->id
            || $enriched->issuer !== $original->issuer
            || $enriched->subject !== $original->subject
            || $enriched->scheme !== $original->scheme) {
            throw new LogicException('identity::errors.invalid_principal_enrichment');
        }

        $this->validateClaims($original, $enriched);

        return $enriched;
    }

    private function validateClaims(PrincipalUser $original, PrincipalUser $enriched): void
    {
        // Platform Contracts exposes values by claim name only. Inspect the
        // immutable collection to discover the names without expanding that API.
        $attributes = new ReflectionProperty(PrincipalUser::class, 'attributes');
        $expected = $actual = [];
        foreach ($attributes->getValue($original) as $claim) {
            $expected[$claim->name][] = [$claim->value, $claim->source];
        }
        foreach ($attributes->getValue($enriched) as $claim) {
            if (isset($expected[$claim->name])) {
                $actual[$claim->name][] = [$claim->value, $claim->source];
            } elseif (! preg_match('/\A[a-z][a-z0-9_-]{0,63}\z/', $claim->source)
                || ! str_starts_with($claim->name, $claim->source.'.')) {
                throw new LogicException('identity::errors.invalid_principal_enrichment');
            }
        }
        foreach ($expected as $name => $claims) {
            if (($actual[$name] ?? null) !== $claims) {
                throw new LogicException('identity::errors.invalid_principal_enrichment');
            }
        }
    }
}
