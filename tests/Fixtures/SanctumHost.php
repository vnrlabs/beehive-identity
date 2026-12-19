<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;

require_once __DIR__.'/SanctumAccount.php';

final class SanctumHost
{
    public const array CREDENTIALS = ['email' => 'member@example.test', 'password' => 'fixture-only'];

    public static function enable(Application $app): void
    {
        $app['config']->set('identity.sanctum_guard', 'sanctum');
    }

    public static function configure(Application $app): void
    {
        $app['config']->set([
            'app.url' => 'https://identity.example.test',
            'app.key' => 'fixture-signing-key',
            'auth.defaults.guard' => 'web',
            'auth.guards.web' => ['driver' => 'session', 'provider' => 'accounts'],
            'auth.guards.sanctum' => ['driver' => 'sanctum', 'provider' => 'accounts'],
            'auth.providers.accounts' => ['driver' => 'eloquent', 'model' => SanctumAccount::class],
            'auth.timebox_duration' => 0,
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
            'hashing.bcrypt.rounds' => 4,
            'sanctum.guard' => ['web'],
            'session.driver' => 'array',
        ]);
        $app['db']->connection()->getSchemaBuilder()->create('host_accounts', static function ($table): void {
            $table->id();
            $table->string('email')->nullable()->unique();
            $table->string('password')->nullable();
            $table->rememberToken();
        });
        $migration = glob(getcwd().'/vendor/laravel/sanctum/database/migrations/*create_personal_access_tokens_table.php')[0];
        (require $migration)->up();
        $app['session.store']->start();
    }

    public static function account(Application $app, int $id = 21): SanctumAccount
    {
        return SanctumAccount::query()->create([
            'id' => $id,
            'email' => $id === 21 ? self::CREDENTIALS['email'] : "member{$id}@example.test",
            'password' => $app['hash']->make(self::CREDENTIALS['password']),
        ]);
    }

    public static function bearer(Application $app, string $plaintext): void
    {
        $app['auth']->forgetGuards();
        $app->instance('request', Request::create('/protected', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$plaintext]));
    }
}
