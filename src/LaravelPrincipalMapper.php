<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use LogicException;
use VnrLabs\Beehive\PlatformContracts\ActorReference;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;

final readonly class LaravelPrincipalMapper implements PrincipalMapper
{
    public function __construct(private Repository $config) {}

    public function map(Authenticatable $identity, string $guardName): PrincipalUser
    {
        $driver = $this->config->get("auth.guards.{$guardName}.driver");
        $issuer = $this->config->get("auth.guards.{$guardName}.principal_issuer", $this->config->get('app.url'));
        $subject = $identity->getAuthIdentifier();
        if (! in_array($driver, ['session', 'sanctum'], true)
            || ! is_string($issuer) || $issuer === ''
            || (! is_int($subject) && ! is_string($subject)) || (string) $subject === '') {
            throw new LogicException('identity::errors.invalid_principal_mapping');
        }

        return new PrincipalUser(new ActorReference('user', (string) $subject), $driver, $issuer, (string) $subject);
    }
}
