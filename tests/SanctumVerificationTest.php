<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Date;
use Laravel\Sanctum\TransientToken;
use PHPUnit\Framework\Attributes\Group;
use VnrLabs\Beehive\Identity\ConfiguredAuthentication;

require_once __DIR__.'/IdentityHostTestCase.php';

#[Group('sanctum')]
final class SanctumVerificationTest extends IdentityHostTestCase
{
    public function test_native_sanctum_verifies_stateful_and_valid_bearer_identities_only(): void
    {
        require_once __DIR__.'/Fixtures/SanctumHost.php';

        $this->inHost(function (Application $app): void {
            SanctumHost::configure($app);
            $account = SanctumHost::account($app);
            $auth = $app->make(ConfiguredAuthentication::class);

            $app['session.store']->put($auth->sessionGuard('web')->getName(), 21);
            self::assertInstanceOf(TransientToken::class, $auth->current('sanctum')->currentAccessToken());
            $app['session.store']->flush();

            $token = $account->createToken('fixture', ['read']);
            $expired = $account->createToken('expired', ['read'], Date::now()->subMinute());
            foreach ([$token->plainTextToken, $expired->plainTextToken, 'invalid'] as $index => $credential) {
                SanctumHost::bearer($app, $credential);
                $identity = $auth->current('sanctum');
                if ($index === 0) {
                    self::assertSame(21, $identity->getAuthIdentifier());
                    self::assertTrue($identity->tokenCan('read'));
                    self::assertFalse($identity->tokenCan('write'));

                    continue;
                }
                self::assertNull($identity);
            }
        });
    }
}
