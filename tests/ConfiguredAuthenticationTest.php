<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use VnrLabs\Beehive\Identity\ConfiguredAuthentication;
use VnrLabs\Beehive\Identity\Exceptions\AuthenticationRejected;
use VnrLabs\Beehive\PlatformContracts\PrincipalContext;

require_once __DIR__.'/IdentityHostTestCase.php';

final class ConfiguredAuthenticationTest extends IdentityHostTestCase
{
    public function test_native_credentials_return_a_candidate_without_establishing_authentication(): void
    {
        $this->inHost(function (Application $app): void {
            $app['config']->set([
                'app.key' => 'fixture-signing-key',
                'auth.defaults.guard' => 'local',
                'auth.guards.local' => ['driver' => 'session', 'provider' => 'local'],
                'auth.providers.local' => ['driver' => 'database', 'table' => 'accounts'],
                'auth.timebox_duration' => 0,
                'database.default' => 'sqlite',
                'database.connections.sqlite.database' => ':memory:',
                'hashing.bcrypt.rounds' => 4,
                'session.driver' => 'array',
            ]);
            $db = $app['db']->connection();
            $db->getSchemaBuilder()->create('accounts', static function ($table): void {
                $table->id();
                $table->string('email');
                $table->string('password');
            });
            $db->table('accounts')->insert([
                'id' => 41, 'email' => 'member@example.test', 'password' => $app['hash']->make('fixture-only'),
            ]);
            $auth = $app->make(ConfiguredAuthentication::class);
            $credentials = ['email' => 'member@example.test', 'password' => 'fixture-only'];

            self::assertSame(41, $auth->verifyCredentials('local', $credentials)->getAuthIdentifier());
            self::assertNull($auth->current('local'));
            self::assertNull($app->make(PrincipalContext::class)->principal());
            self::assertSame([], $app['session.store']->all());

            try {
                $auth->verifyCredentials('local', array_replace($credentials, ['password' => 'wrong']));
                self::fail('Expected native provider rejection.');
            } catch (AuthenticationRejected $failure) {
                self::assertSame(AuthenticationRejected::FAILURE_CODE, $failure->failureInformation()->code);
            }

            $app['session.store']->put($auth->sessionGuard('local')->getName(), 41);
            $app['auth']->forgetGuards();
            self::assertSame(41, $auth->current('local')->getAuthIdentifier());
        });
    }

    public function test_configured_request_guard_verifies_a_trusted_identity_without_a_local_row(): void
    {
        $this->inHost(function (Application $app): void {
            $identity = new GenericUser(['id' => 'remote-subject']);
            $app['auth']->viaRequest('trusted', static fn (Request $request): ?Authenticatable => $request->bearerToken() === 'verified-fixture' ? $identity : null);
            $app['config']->set('auth.guards.remote', ['driver' => 'trusted']);
            $auth = $app->make(ConfiguredAuthentication::class);

            self::assertNull($auth->current('remote'));
            $app['auth']->forgetGuards();
            $app->instance('request', Request::create('/protected', server: ['HTTP_AUTHORIZATION' => 'Bearer verified-fixture']));
            self::assertSame($identity, $auth->current('remote'));
            self::assertNull($app->make(PrincipalContext::class)->principal());

            $this->expectException(LogicException::class);
            $this->expectExceptionMessage('identity::errors.unsupported_guard');
            $auth->current('absent');
        });
    }
}
