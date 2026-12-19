<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Auth\AuthManager;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;

final readonly class ConfiguredAuthentication
{
    public function __construct(private AuthManager $auth) {}

    public function guard(string $guardName): Guard
    {
        if ($guardName === '' || $guardName === '0') {
            throw new LogicException('identity::errors.unsupported_guard');
        }

        try {
            return $this->auth->guard($guardName);
        } catch (InvalidArgumentException) {
            throw new LogicException('identity::errors.unsupported_guard');
        }
    }

    public function sessionGuard(string $guardName): SessionGuard
    {
        $guard = $this->guard($guardName);
        if (! $guard instanceof SessionGuard) {
            throw new LogicException('identity::errors.unsupported_guard');
        }

        return $guard;
    }

    public function verifyCredentials(string $guardName, #[SensitiveParameter] array $credentials): Authenticatable
    {
        return $this->credentialCandidate($guardName, $credentials) ?? throw new AuthenticationRejected;
    }

    /** @internal */
    public function credentialCandidate(string $guardName, #[SensitiveParameter] array $credentials): ?Authenticatable
    {
        $guard = $this->sessionGuard($guardName);

        return $guard->validate($credentials) ? $guard->getLastAttempted() : null;
    }

    public function current(string $guardName): ?Authenticatable
    {
        return $this->guard($guardName)->user();
    }
}
