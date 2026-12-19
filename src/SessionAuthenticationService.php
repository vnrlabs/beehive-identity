<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Closure;
use Illuminate\Auth\Access\Response;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use LogicException;
use SensitiveParameter;
use Throwable;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;

final readonly class SessionAuthenticationService
{
    public function __construct(
        private ConfiguredAuthentication $authentication,
        private PrincipalMapping $mapping,
        private AuthenticationLifecycle $lifecycle,
    ) {}

    /** @param (Closure(Authenticatable, SessionGuard): Response)|null $shouldAuthenticate Trusted host policy. */
    public function login(
        string $guardName,
        #[SensitiveParameter] array $credentials,
        bool $remember = false,
        ?Closure $shouldAuthenticate = null,
    ): PrincipalUser {
        $this->lifecycle->clear();
        $guard = $this->authentication->sessionGuard($guardName);
        $this->lifecycle->beginLogin($guardName);
        $principal = null;
        $decision = null;

        try {
            $accepted = $guard->attemptWhen($credentials, function (Authenticatable $verified, SessionGuard $nativeGuard) use ($guardName, $shouldAuthenticate, &$principal, &$decision): bool {
                if ($shouldAuthenticate !== null) {
                    $decision = AuthenticationDecision::requireResponse($shouldAuthenticate($verified, $nativeGuard));
                    if ($decision->denied()) {
                        return false;
                    }
                }

                $principal = $this->mapping->mapVerified($verified, $guardName);

                return true;
            }, $remember);
        } catch (Throwable $failure) {
            if ($principal !== null) {
                try {
                    $this->terminate($guard);
                } finally {
                    throw $failure;
                }
            }

            throw $failure;
        }

        if (! $accepted) {
            $this->lifecycle->rejectLogin($guardName, $decision);
        }
        if ($principal === null) {
            $this->terminate($guard);

            throw new LogicException('identity::errors.invalid_principal_mapping');
        }

        $this->lifecycle->loggedIn($guardName, $principal);

        return $principal;
    }

    public function logout(string $guardName): void
    {
        try {
            $guard = $this->authentication->sessionGuard($guardName);
            $verified = $guard->user() ?? throw new AuthenticationRejected;
            $principal = $this->mapping->mapVerified($verified, $guardName);
            $this->lifecycle->beginLogout($guardName, $principal);
        } catch (Throwable $failure) {
            $this->lifecycle->clear();

            throw $failure;
        }

        $this->terminate($guard);
        $this->lifecycle->loggedOut($guardName, $principal);
    }

    private function terminate(SessionGuard $guard): void
    {
        try {
            $guard->logout();
        } finally {
            $guard->forgetUser();
            $this->lifecycle->clear();
            $session = $guard->getSession();
            try {
                $session->invalidate();
            } finally {
                $session->regenerateToken();
            }
        }
    }
}
