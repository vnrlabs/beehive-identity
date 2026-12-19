<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Closure;
use DateTimeInterface;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Access\Response;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Eloquent\Model;
use Laravel\Sanctum\HasApiTokens;
use Laravel\Sanctum\NewAccessToken;
use Laravel\Sanctum\PersonalAccessToken;
use LogicException;
use SensitiveParameter;
use Throwable;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;

final readonly class TokenAuthenticationService
{
    public function __construct(
        private ConfiguredAuthentication $authentication,
        private PrincipalMapping $mapping,
        private AuthenticationLifecycle $lifecycle,
        private Repository $config,
        private string $guardName,
    ) {}

    /**
     * @param  list<string>  $abilities
     * @param  Closure(Authenticatable, string, list<string>, ?DateTimeInterface): Response  $authorize
     */
    public function login(
        string $credentialGuard,
        #[SensitiveParameter] array $credentials,
        string $name,
        array $abilities,
        Closure $authorize,
        ?DateTimeInterface $expiresAt = null,
    ): string {
        $this->lifecycle->beginLogin($this->guardName);
        $verified = $this->authentication->credentialCandidate($credentialGuard, $credentials);
        if ($verified === null) {
            $this->lifecycle->rejectLogin($this->guardName);
        }

        $decision = AuthenticationDecision::requireResponse($authorize($verified, $name, $abilities, $expiresAt));
        if ($decision->denied()) {
            $this->lifecycle->rejectLogin($this->guardName, $decision);
        }

        $owner = $this->tokenable($verified);
        $principal = $this->mapping->mapVerified($owner, $this->guardName);
        $plaintext = $this->createToken($owner, $name, $abilities, $expiresAt);
        $this->lifecycle->loggedIn($this->guardName, $principal);

        return $plaintext;
    }

    /**
     * @param  list<string>  $abilities
     * @param  Closure(Authenticatable, string, list<string>, ?DateTimeInterface): Response  $authorize
     */
    public function issue(string $name, array $abilities, Closure $authorize, ?DateTimeInterface $expiresAt = null): string
    {
        $owner = $this->currentOwner();
        AuthenticationDecision::authorizeTokenOperation($authorize($owner, $name, $abilities, $expiresAt));

        return $this->createToken($owner, $name, $abilities, $expiresAt);
    }

    /**
     * @param  Closure(Authenticatable): Response  $authorize
     * @return list<array{id: int|string, name: string, abilities: list<string>, createdAt: ?string, lastUsedAt: ?string, expiresAt: ?string}>
     */
    public function listTokens(Closure $authorize): array
    {
        $owner = $this->currentOwner();
        AuthenticationDecision::authorizeTokenOperation($authorize($owner));
        $tokens = $owner->tokens();
        $key = $tokens->getRelated()->getKeyName();

        return $tokens->orderBy($key)->get([$key, 'name', 'abilities', 'created_at', 'last_used_at', 'expires_at'])
            ->map(static fn (PersonalAccessToken $token): array => [
                'id' => $token->getKey(),
                'name' => $token->name,
                'abilities' => $token->abilities,
                'createdAt' => $token->created_at?->toISOString(),
                'lastUsedAt' => $token->last_used_at?->toISOString(),
                'expiresAt' => $token->expires_at?->toISOString(),
            ])->all();
    }

    /** @param Closure(Authenticatable, int|string): Response $authorize */
    public function revoke(int|string $tokenId, Closure $authorize): void
    {
        $owner = $this->currentOwner();
        AuthenticationDecision::authorizeTokenOperation($authorize($owner, $tokenId));
        $token = $owner->tokens()->whereKey($tokenId)->first();
        $this->requireAuthorization($token !== null);
        $this->deleteToken($owner, $token->getKey(), 'specific');
    }

    /** @param Closure(Authenticatable): Response $authorize */
    public function revokeAll(Closure $authorize): int
    {
        $owner = $this->currentOwner();
        AuthenticationDecision::authorizeTokenOperation($authorize($owner));

        $this->lifecycle->beginTokenRevoke($this->guardName, 'all', null);
        $count = $owner->tokens()->delete();
        $this->finishRevocation($owner, 'all', null, $count);

        return $count;
    }

    public function logout(): void
    {
        try {
            $owner = $this->currentOwner();
            $token = $owner->currentAccessToken();
            if (! $token instanceof PersonalAccessToken || ! $token->exists || $token->getKey() === null) {
                throw new LogicException('identity::errors.persistent_token_required');
            }

            $principal = $this->mapping->mapVerified($owner, $this->guardName);
            $this->lifecycle->beginLogout($this->guardName, $principal);
            $this->deleteToken($owner, $token->getKey(), 'current');
        } catch (Throwable $failure) {
            $this->lifecycle->clear();

            throw $failure;
        }

        $this->lifecycle->loggedOut($this->guardName, $principal);
    }

    private function currentOwner(): Model&Authenticatable
    {
        return $this->tokenable($this->authentication->current($this->guardName) ?? throw new AuthenticationRejected);
    }

    private function tokenable(Authenticatable $identity): Model&Authenticatable
    {
        $provider = $this->config->get("auth.guards.{$this->guardName}.provider");
        $model = $provider === null ? null : $this->config->get("auth.providers.{$provider}.model");
        if (! $identity instanceof Model || ! $identity->exists
            || ! in_array(HasApiTokens::class, class_uses_recursive($identity), true)
            || ($provider !== null && (! is_string($model) || ! $identity instanceof $model))) {
            throw new LogicException('identity::errors.unsupported_token_owner');
        }

        return $identity;
    }

    /** @param list<string> $abilities */
    private function createToken(Model&Authenticatable $owner, string $name, array $abilities, ?DateTimeInterface $expiresAt): string
    {
        $this->lifecycle->beginTokenIssue($this->guardName);
        $issued = $owner->tokens()->getRelated()->getConnection()->transaction(static function () use ($owner, $name, $abilities, $expiresAt): NewAccessToken {
            $issued = $owner->createToken($name, $abilities, $expiresAt);
            if (! $issued->accessToken->exists || $issued->accessToken->getKey() === null) {
                throw new LogicException('identity::errors.token_operation_failed');
            }

            return $issued;
        });
        $this->lifecycle->tokenIssued($this->guardName, $issued->accessToken->getKey());

        return $issued->plainTextToken;
    }

    private function deleteToken(Model&Authenticatable $owner, int|string $tokenId, string $scope): void
    {
        $this->lifecycle->beginTokenRevoke($this->guardName, $scope, $tokenId);
        $count = $owner->tokens()->whereKey($tokenId)->delete();
        $this->requireAuthorization($count === 1);
        $this->finishRevocation($owner, $scope, $tokenId, $count);
    }

    private function finishRevocation(Model&Authenticatable $owner, string $scope, int|string|null $tokenId, int $count): void
    {
        $current = $owner->currentAccessToken();
        try {
            $this->lifecycle->tokenRevoked($this->guardName, $scope, $tokenId, $count);
        } finally {
            if ($current instanceof PersonalAccessToken && ($scope === 'all' || $current->getKey() === $tokenId)) {
                $this->lifecycle->clear();
                $this->authentication->guard($this->guardName)->forgetUser();
            }
        }
    }

    private function requireAuthorization(bool $allowed): void
    {
        if (! $allowed) {
            throw new AuthorizationException('identity::errors.token_operation_denied');
        }
    }
}
