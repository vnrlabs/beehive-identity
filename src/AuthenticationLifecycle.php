<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Access\Response;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;
use VnrLabs\Beehive\PlatformFoundation\Context\PrincipalScope;
use VnrLabs\Beehive\PlatformFoundation\Exceptions\ProblemMappingRegistry;
use VnrLabs\Beehive\PlatformHookContracts\HookArguments;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

/** @internal */
final readonly class AuthenticationLifecycle
{
    public function __construct(
        private PrincipalScope $scope,
        private ProblemMappingRegistry $problems,
        private ?HookDispatcher $hooks = null,
    ) {}

    public function beginLogin(string $guardName): void
    {
        $this->clear();
        $this->action('identity.login.before', ['guardName' => $guardName]);
    }

    public function rejectLogin(string $guardName, ?Response $decision = null): never
    {
        $this->clear();
        $this->action('identity.login.failed', [
            'guardName' => $guardName,
            'failureCode' => AuthenticationRejected::FAILURE_CODE,
        ]);

        try {
            $decision?->authorize();
        } catch (AuthorizationException $denial) {
            if ($this->problems->restrictionFor($denial) !== null) {
                throw $denial;
            }
        }

        throw new AuthenticationRejected;
    }

    public function loggedIn(string $guardName, PrincipalUser $principal): void
    {
        $this->scope->publish($principal);
        $this->action('identity.login.after', ['guardName' => $guardName, 'principal' => $principal]);
    }

    public function beginLogout(string $guardName, PrincipalUser $principal): void
    {
        $this->action('identity.logout.before', ['guardName' => $guardName, 'principal' => $principal]);
    }

    public function loggedOut(string $guardName, PrincipalUser $principal): void
    {
        $this->clear();
        $this->action('identity.logout.after', ['guardName' => $guardName, 'principal' => $principal]);
    }

    public function beginTokenIssue(string $guardName): void
    {
        $this->action('identity.token.issue.before', ['guardName' => $guardName]);
    }

    public function tokenIssued(string $guardName, int|string $tokenId): void
    {
        $this->action('identity.token.issue.after', ['guardName' => $guardName, 'tokenId' => $tokenId]);
    }

    public function beginTokenRevoke(string $guardName, string $scope, int|string|null $tokenId): void
    {
        $this->action('identity.token.revoke.before', compact('guardName', 'scope', 'tokenId'));
    }

    public function tokenRevoked(string $guardName, string $scope, int|string|null $tokenId, int $revokedCount): void
    {
        $this->action('identity.token.revoke.after', compact('guardName', 'scope', 'tokenId', 'revokedCount'));
    }

    public function clear(): void
    {
        $this->scope->clear();
    }

    private function action(string $name, array $arguments): void
    {
        $this->hooks?->doAction($name, new HookArguments($arguments));
    }
}
