<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Foundation\Application;

final class TrustedSessionProvider implements UserProvider
{
    public const array CREDENTIALS = ['subject' => 'remote-41', 'proof' => 'fixture-only'];

    public bool $allowsLogin = true;

    public static function configure(Application $app): self
    {
        $provider = new self;
        $app['auth']->provider('trusted_fixture', static fn (): self => $provider);
        $app['config']->set([
            'app.url' => 'https://local.example.test',
            'auth.defaults.guard' => 'trusted',
            'auth.guards.trusted' => [
                'driver' => 'session',
                'provider' => 'trusted',
                'principal_issuer' => 'urn:fixture:trusted-provider',
            ],
            'auth.providers.trusted' => ['driver' => 'trusted_fixture'],
            'auth.timebox_duration' => 0,
            'session.driver' => 'array',
        ]);
        $app['session.store']->start();

        return $provider;
    }

    public function retrieveById($identifier): ?Authenticatable
    {
        return $identifier === self::CREDENTIALS['subject'] ? new GenericUser([
            'id' => $identifier,
            'password' => '',
            'remember_token' => null,
        ]) : null;
    }

    public function retrieveByToken($identifier, #[SensitiveParameter] $token): ?Authenticatable
    {
        return null;
    }

    public function updateRememberToken(Authenticatable $user, #[SensitiveParameter] $token): void {}

    public function retrieveByCredentials(#[SensitiveParameter] array $credentials): ?Authenticatable
    {
        return $this->retrieveById($credentials['subject'] ?? null);
    }

    public function validateCredentials(Authenticatable $user, #[SensitiveParameter] array $credentials): bool
    {
        return $this->allowsLogin && ($credentials['proof'] ?? null) === self::CREDENTIALS['proof'];
    }

    public function rehashPasswordIfRequired(Authenticatable $user, #[SensitiveParameter] array $credentials, bool $force = false): void {}
}
