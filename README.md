# Beehive Identity

`vnrlabs/identity` is a PHP 8.5 and Laravel 13 package. Laravel discovers its service provider. Install it in the host through Composer. The host selects Laravel guards and providers and supplies any required account store. Platform Contracts, Platform Foundation and Hook Contracts install with Identity.

The package owns no account table, password recovery or authentication routes. Sanctum is optional. Identity leaves the host's native guard configuration in place.

From the package directory, run `composer validate --strict --no-check-lock` and `composer --working-dir=tests/ci test`. The test harness installs Identity into a separate Laravel host with no account store.

The host configures identity verification through `auth.guards` and `auth.providers`. Identity verifies requests through the selected guard. A credential check on a native session guard returns the verified candidate before establishing a session.

To also exercise native Sanctum stateful and bearer verification, run `IDENTITY_TEST_SANCTUM=1 composer --working-dir=tests/ci test`. The test host installs Sanctum 4.3 or a compatible 4.x release without adding a production dependency.

Configure `auth.guards.<name>.principal_mapper` with a class implementing `PrincipalMapper` to map a verified native `Authenticatable`. Laravel resolves it through dependency injection. The default mapper uses the native session or Sanctum driver, the stable provider identifier, and `principal_issuer` (falling back to `app.url`). It copies no provider attributes. Custom mappers can add explicitly approved and source-labelled claims. Configure disambiguation in the mapper when identity sources can share identifiers.

For protected requests, place Foundation's `ScopePrincipal` at the outside of the request pipeline, then run native authentication (for example `auth:web`), then `PublishPrincipal::class.':web'` before authorization and the protected handler. A route that allows guests can use `PublishPrincipal` without requiring Laravel's `auth` middleware. Consume the current immutable principal through `PrincipalContext`. The middleware leaves the native guard user intact and clears the neutral scope when the request exits.

Inject `SessionAuthenticationService` for native session login and logout, including Sanctum's stateful SPA session flows. Call `login($guardName, $credentials, $remember = false, $shouldAuthenticate = null)` or `logout($guardName)` through the host's configured session middleware. The optional trusted closure runs after the provider verifies credentials and before Laravel establishes the session. Keep credential input and host eligibility checks outside hooks. Login returns the confirmed immutable principal. The neutral dispatcher, when bound by the host, receives the five explicit lifecycle actions with a guard name, safe rejection code or immutable principal as applicable. A success observer may throw after the operation has succeeded.

## Personal access tokens

Install a Laravel 13-compatible `laravel/sanctum:^4.3`, configure its guard and provider, apply its native migration, and use a host model with `HasApiTokens`. Set `identity.sanctum_guard` to the configured Sanctum guard name to enable `TokenAuthenticationService`.

- `login($credentialGuard, $credentials, $name, $abilities, $authorize, $expiresAt = null)` verifies native provider credentials, applies host authorization, then issues a native token and publishes the principal. `issue($name, $abilities, $authorize, $expiresAt = null)` requires an existing verified owner.
- Both methods require a trusted callback receiving the native identity, name, requested abilities, and expiry. The host decides which abilities and expiration are permitted. Both methods return the plaintext token once. Never log that result or add it to a hook or principal.
- `listTokens($authorize)` returns owned metadata. `revoke($tokenId, $authorize)` and `revokeAll($authorize)` act on the verified identity's own tokens. Each requires an explicit host decision. These management operations leave separate sessions in place.
- `logout()` revokes the verified current persistent bearer token. Use `SessionAuthenticationService` to end a stateful SPA session.

Identity publishes `identity.token.issue.before`, `identity.token.issue.after`, `identity.token.revoke.before`, and `identity.token.revoke.after` through the host's optional hook dispatcher. Issuance carries the guard name and, after persistence, the token ID. Revocation also carries the scope (`current`, `specific` or `all`), a token ID for single-token operations, and the actual deletion count after persistence. A before-action exception stops the token mutation. An after-action exception propagates after the mutation and can prevent the caller from receiving a result.

Host eligibility and token authorization callbacks return a native Laravel authorization response. Return `Response::allow()` or `Response::deny()` and use a Foundation-registered string reason code for a public verified login denial. Session login still supports an omitted callback. A supplied callback returning a boolean or null fails closed. Credential verification comes before login eligibility.

## Standalone CI

Run `composer --working-dir=tests/ci test` with PHP 8.5, Git and Composer. The test fixture fetches the pinned standalone dependencies into a temporary directory. Development aliases exist only in the clean consumer fixture. See [migration provenance](MIGRATION_PROVENANCE.md) for the original source revision.
