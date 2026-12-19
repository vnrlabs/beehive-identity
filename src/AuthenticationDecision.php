<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Auth\Access\Response;
use LogicException;

/** @internal */
final class AuthenticationDecision
{
    public static function requireResponse(mixed $decision): Response
    {
        if (! $decision instanceof Response) {
            throw new LogicException('identity::errors.invalid_authentication_decision');
        }

        return $decision;
    }

    public static function authorizeTokenOperation(mixed $result): void
    {
        $decision = self::requireResponse($result);
        if ($decision->denied()) {
            Response::deny('identity::errors.token_operation_denied', $decision->code())
                ->withStatus($decision->status())->authorize();
        }
    }
}
