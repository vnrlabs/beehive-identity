<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity\Http\Middleware;

use Closure;
use Illuminate\Auth\AuthManager;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use VnrLabs\Beehive\Identity\PrincipalMapping;
use VnrLabs\Beehive\PlatformFoundation\Context\PrincipalScope;
use VnrLabs\Beehive\PlatformFoundation\Http\Middleware\ScopePrincipal;

final readonly class PublishPrincipal
{
    public function __construct(
        private AuthManager $auth,
        private PrincipalMapping $mapping,
        private PrincipalScope $principal,
        private ScopePrincipal $scope,
    ) {}

    public function handle(Request $request, Closure $next, ?string $guardName = null): Response
    {
        return $this->scope->handle($request, function (Request $request) use ($next, $guardName): Response {
            $verified = $this->mapping->current($guardName ?? $this->auth->getDefaultDriver());
            if ($verified !== null) {
                $this->principal->publish($verified);
            }

            return $next($request);
        });
    }
}
