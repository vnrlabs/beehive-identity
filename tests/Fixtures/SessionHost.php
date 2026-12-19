<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;

final class SessionHost
{
    public const array CREDENTIALS = ['email' => 'member@example.test', 'password' => 'fixture-only'];

    public static function configure(Application $app): void
    {
        $app['config']->set([
            'app.url' => 'https://identity.example.test',
            'app.key' => 'fixture-signing-key',
            'auth.defaults.guard' => 'web',
            'auth.guards.web' => ['driver' => 'session', 'provider' => 'accounts'],
            'auth.providers.accounts' => ['driver' => 'database', 'table' => 'accounts'],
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
            $table->rememberToken();
        });
        $db->table('accounts')->insert(array_replace(self::CREDENTIALS, [
            'id' => 41, 'password' => $app['hash']->make(self::CREDENTIALS['password']),
        ]));
        $app['session.store']->start();
    }
}
